"""
workers/worker_ooxml.py — Standalone Sandboxed OOXML CDR Worker Daemon.

Consumes tasks from `cdr.tasks.ooxml`, executes MCE alternate content resolution,
performs dependency closure and deterministic package reconstruction, and publishes
results back to `cdr.results`. Runs unprivileged with strict resource limits.
"""

from __future__ import annotations

import logging
import os
import signal
import sys
import time
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from queue_manager import QUEUE_TASKS_OOXML, QueueManager, ResultPayload, TaskPayload
from sanitizer import sanitize_ppt_ooxml_with_report, compute_sha256
from structured_logger import configure_structured_logging

configure_structured_logging()
logger = logging.getLogger("ooxml_worker")

HEARTBEAT_FILE = Path(os.environ.get("WORKER_HEARTBEAT_FILE", "/tmp/cdr_worker_ooxml.heartbeat"))
_SEVERITY_SCORE = {"CRITICAL": 90, "HIGH": 70, "MEDIUM": 40, "LOW": 20, "INFO": 10}


def _touch_heartbeat() -> None:
    try:
        HEARTBEAT_FILE.parent.mkdir(parents=True, exist_ok=True)
        HEARTBEAT_FILE.write_text(str(time.time()), encoding="utf-8")
    except OSError as exc:
        logger.debug("Could not update heartbeat file %s: %s", HEARTBEAT_FILE, exc)


def process_ooxml_task(payload: TaskPayload) -> ResultPayload:
    """
    Process a single OOXML sanitization task.
    Pure functional processor, testable in isolation without a running broker.
    """
    t0 = time.perf_counter()
    input_path = payload.input_path
    output_path = payload.output_path

    try:
        report = sanitize_ppt_ooxml_with_report(
            input_path=input_path,
            output_path=output_path,
            user_id=payload.user_id,
        )

        detections = []
        for match in report.threat_matches:
            defn = getattr(match, "definition", None)
            threat_id = getattr(defn, "id", getattr(match, "threat_id", "UNKNOWN"))
            threat_name = getattr(defn, "name", threat_id)
            category_obj = getattr(defn, "category", "active_content")
            category = category_obj.value if hasattr(category_obj, "value") else str(category_obj)
            severity_obj = getattr(defn, "severity", "medium")
            severity = severity_obj.value if hasattr(severity_obj, "value") else str(severity_obj)
            node_id = getattr(match, "node_id", getattr(match, "matched_node_id", "Package Graph"))
            explanation = getattr(match, "explanation", f"Rule {threat_id} matched on {node_id}")

            detections.append({
                "threat_id": threat_id,
                "item": threat_name,
                "location": node_id,
                "reason": explanation,
                "score": _SEVERITY_SCORE.get(severity.upper(), 40),
                "action": "REMOVED",
                "category": category,
                "severity": severity,
            })

        out_sha256 = compute_sha256(report.output_path)
        dur_ms = int((time.perf_counter() - t0) * 1000)

        return ResultPayload(
            task_id=payload.task_id,
            scan_id=payload.scan_id,
            status="COMPLETED",
            execution_time_ms=dur_ms,
            detections=detections,
            sha256=out_sha256,
            output_path=report.output_path,
            error_message=None,
        )

    except Exception as exc:
        dur_ms = int((time.perf_counter() - t0) * 1000)
        logger.warning("Task %s failed: %s", payload.task_id, exc)
        return ResultPayload(
            task_id=payload.task_id,
            scan_id=payload.scan_id,
            status="FAILED",
            execution_time_ms=dur_ms,
            detections=[],
            sha256=None,
            output_path=None,
            error_message=str(exc),
        )


def main():
    """Continuous worker daemon loop consuming from RabbitMQ with reconnect & SIGTERM handling."""
    import pika

    shutdown_requested = False

    def _handle_signal(signum, _frame):
        nonlocal shutdown_requested
        logger.info("OOXML Worker received signal %s; shutting down gracefully.", signum)
        shutdown_requested = True

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    qm = QueueManager()
    host = qm.host or "localhost"
    backoff = 1.0

    while not shutdown_requested:
        connection = None
        try:
            logger.info("Connecting to RabbitMQ broker at %s:%s...", host, qm.port)
            credentials = pika.PlainCredentials(qm.username, qm.password)
            parameters = pika.ConnectionParameters(
                host=host,
                port=qm.port,
                virtual_host=qm.virtual_host,
                credentials=credentials,
                heartbeat=60,
                blocked_connection_timeout=300,
            )

            connection = pika.BlockingConnection(parameters)
            channel = connection.channel()
            channel.queue_declare(queue=QUEUE_TASKS_OOXML, durable=True)
            channel.basic_qos(prefetch_count=1)
            backoff = 1.0
            _touch_heartbeat()

            def on_message(ch, method, properties, body):
                try:
                    payload = TaskPayload.from_json(body.decode("utf-8"))
                    logger.info("Received OOXML Task %s (Scan ID: %s)", payload.task_id, payload.scan_id)
                    result = process_ooxml_task(payload)
                    if not qm.publish_result(result):
                        logger.error("Failed to publish result for task %s; requeueing.", payload.task_id)
                        ch.basic_nack(delivery_tag=method.delivery_tag, requeue=True)
                        return
                    ch.basic_ack(delivery_tag=method.delivery_tag)
                    _touch_heartbeat()
                    logger.info("Completed OOXML Task %s with status %s", payload.task_id, result.status)
                except Exception as exc:
                    logger.exception("Failed to process message: %s", exc)
                    ch.basic_nack(delivery_tag=method.delivery_tag, requeue=False)

            channel.basic_consume(queue=QUEUE_TASKS_OOXML, on_message_callback=on_message)
            logger.info("OOXML Worker daemon active and listening on '%s'.", QUEUE_TASKS_OOXML)

            while not shutdown_requested:
                connection.process_data_events(time_limit=5.0)
                _touch_heartbeat()

        except Exception as exc:
            if shutdown_requested:
                break
            logger.warning("OOXML Worker connection error (%s); retrying in %.1fs...", exc, backoff)
            time.sleep(backoff)
            backoff = min(backoff * 2.0, 30.0)
        finally:
            if connection is not None and connection.is_open:
                try:
                    connection.close()
                except Exception:
                    pass

    logger.info("OOXML Worker stopped cleanly.")


if __name__ == "__main__":
    main()
