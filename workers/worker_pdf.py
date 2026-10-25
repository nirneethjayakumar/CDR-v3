"""
workers/worker_pdf.py — Standalone Sandboxed PDF CDR Worker Daemon.

Consumes tasks from `cdr.tasks.pdf`, executes the pre-parser triage screener,
runs the AST graph dependency closure engine, and publishes results back to
`cdr.results`. Runs unprivileged with strict resource limits.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core_engine.pdf.screener import PDFIDScreener, PDFPreTriageError
from queue_manager import QUEUE_TASKS_PDF, QueueManager, ResultPayload, TaskPayload
from sanitizer import sanitize_pdf_with_report, compute_sha256

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] [%(levelname)s] [pdf_worker] %(message)s",
)
logger = logging.getLogger("pdf_worker")


def process_pdf_task(payload: TaskPayload) -> ResultPayload:
    """
    Process a single PDF sanitization task.
    Pure functional processor, testable in isolation without a running broker.
    """
    t0 = time.perf_counter()
    input_path = payload.input_path
    output_path = payload.output_path

    try:
        # Step 0: Pre-Parser Lexical Triage Screener (PDFID Circuit Breaker)
        screener = PDFIDScreener()
        triage_report = screener.inspect(input_path)
        if not triage_report.is_safe_to_parse:
            raise PDFPreTriageError(triage_report.rejection_reason)

        # Step 1-4: Dependency-Aware AST Reconstruction
        report = sanitize_pdf_with_report(
            input_path=input_path,
            output_path=output_path,
            user_id=payload.user_id,
        )

        detections = []
        for match in report.threat_matches:
            detections.append({
                "threat_id": match.threat_id,
                "item": match.matched_node_id,
                "location": "Document AST",
                "reason": f"Rule {match.threat_id} matched on {match.matched_node_id}",
                "score": 50,
                "action": "REMOVED",
                "category": getattr(match, "category", "active_content"),
                "severity": getattr(match, "severity", "medium"),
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
    """Continuous worker daemon loop consuming from RabbitMQ."""
    import pika

    qm = QueueManager()
    host = qm.host or "localhost"
    logger.info("Connecting to RabbitMQ broker at %s:%s...", host, qm.port)

    credentials = pika.PlainCredentials(qm.username, qm.password)
    parameters = pika.ConnectionParameters(
        host=host,
        port=qm.port,
        virtual_host=qm.virtual_host,
        credentials=credentials,
        heartbeat=600,
        blocked_connection_timeout=300,
    )

    connection = pika.BlockingConnection(parameters)
    channel = connection.channel()
    channel.queue_declare(queue=QUEUE_TASKS_PDF, durable=True)
    channel.basic_qos(prefetch_count=1)

    def on_message(ch, method, properties, body):
        try:
            payload = TaskPayload.from_json(body.decode("utf-8"))
            logger.info("Received PDF Task %s (Scan ID: %s)", payload.task_id, payload.scan_id)
            result = process_pdf_task(payload)
            qm.publish_result(result)
            ch.basic_ack(delivery_tag=method.delivery_tag)
            logger.info("Completed PDF Task %s with status %s", payload.task_id, result.status)
        except Exception as exc:
            logger.exception("Failed to process message: %s", exc)
            ch.basic_nack(delivery_tag=method.delivery_tag, requeue=False)

    channel.basic_consume(queue=QUEUE_TASKS_PDF, on_message_callback=on_message)
    logger.info("PDF Worker daemon active and listening on '%s'.", QUEUE_TASKS_PDF)
    try:
        channel.start_consuming()
    except KeyboardInterrupt:
        logger.info("PDF Worker stopping.")
        channel.stop_consuming()
        connection.close()


if __name__ == "__main__":
    main()
