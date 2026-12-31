"""
workers/result_consumer.py — Asynchronous CDR Result Consumer Daemon.

Consumes completed/failed ResultPayload messages from `cdr.results`, persists
detections and final scan status in SQLite via ScanCoordinator, and performs
isolated ECDSA cryptographic signing on the host/coordinator side.
"""

from __future__ import annotations

import logging
import os
import signal
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from db import get_db, init_db
from queue_manager import QUEUE_RESULTS, QueueManager, ResultPayload
from scan_coordinator import ScanCoordinator
from structured_logger import configure_structured_logging
from workspace import get_base_dir

configure_structured_logging()
logger = logging.getLogger("result_consumer")

HEARTBEAT_FILE = Path(os.environ.get("WORKER_HEARTBEAT_FILE", "/tmp/cdr_result_consumer.heartbeat"))


def _touch_heartbeat() -> None:
    try:
        HEARTBEAT_FILE.parent.mkdir(parents=True, exist_ok=True)
        HEARTBEAT_FILE.write_text(str(time.time()), encoding="utf-8")
    except OSError as exc:
        logger.debug("Could not update heartbeat file %s: %s", HEARTBEAT_FILE, exc)


def handle_result_payload(result: ResultPayload, coordinator: ScanCoordinator | None = None) -> bool:
    """Persist a single ResultPayload into SQLite. Returns True on success."""
    coord = coordinator or ScanCoordinator()
    db = get_db()
    try:
        coord.process_completed_worker_result(db, result)
        return True
    except Exception as exc:
        logger.exception("Failed to persist worker result for scan_id=%s: %s", result.scan_id, exc)
        try:
            db.rollback()
        except Exception:
            pass
        return False
    finally:
        db.close()


def main():
    import pika

    init_db(get_base_dir() / "db" / "cdr.db")
    coordinator = ScanCoordinator()
    shutdown_requested = False

    def _handle_signal(signum, _frame):
        nonlocal shutdown_requested
        logger.info("Result consumer received signal %s; shutting down gracefully.", signum)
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
            channel.queue_declare(queue=QUEUE_RESULTS, durable=True)
            channel.basic_qos(prefetch_count=1)
            backoff = 1.0
            _touch_heartbeat()

            def on_message(ch, method, properties, body):
                try:
                    result = ResultPayload.from_json(body.decode("utf-8"))
                    if handle_result_payload(result, coordinator=coordinator):
                        ch.basic_ack(delivery_tag=method.delivery_tag)
                        _touch_heartbeat()
                        logger.info("Persisted result for scan_id=%s status=%s", result.scan_id, result.status)
                    else:
                        ch.basic_nack(delivery_tag=method.delivery_tag, requeue=True)
                except Exception as exc:
                    logger.exception("Malformed result message: %s", exc)
                    ch.basic_nack(delivery_tag=method.delivery_tag, requeue=False)

            channel.basic_consume(queue=QUEUE_RESULTS, on_message_callback=on_message)
            logger.info("Result consumer active and listening on '%s'.", QUEUE_RESULTS)

            while not shutdown_requested:
                connection.process_data_events(time_limit=5.0)
                _touch_heartbeat()

        except Exception as exc:
            if shutdown_requested:
                break
            logger.warning("Result consumer connection error (%s); retrying in %.1fs...", exc, backoff)
            time.sleep(backoff)
            backoff = min(backoff * 2.0, 30.0)
        finally:
            if connection is not None and connection.is_open:
                try:
                    connection.close()
                except Exception:
                    pass

    logger.info("Result consumer stopped cleanly.")


if __name__ == "__main__":
    main()
