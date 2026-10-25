"""
queue_manager.py — RabbitMQ Queue Abstraction & In-Memory Fallback Client.

Provides a unified interface for dispatching document sanitization tasks to
distributed background workers, with automatic graceful fallback to synchronous
in-process execution when a RabbitMQ broker is not configured or unavailable.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import asdict, dataclass
from typing import Any, Callable, Dict, Optional

logger = logging.getLogger(__name__)

# Canonical queue names
QUEUE_TASKS_PDF = "cdr.tasks.pdf"
QUEUE_TASKS_OOXML = "cdr.tasks.ooxml"
QUEUE_RESULTS = "cdr.results"
EXCHANGE_DIRECT = "cdr.direct"


@dataclass(frozen=True)
class TaskPayload:
    task_id: str
    scan_id: int
    user_id: int
    file_category: str
    input_path: str
    output_path: str
    original_filename: str
    sha256: str
    created_at: str

    def to_json(self) -> str:
        return json.dumps(asdict(self))

    @classmethod
    def from_json(cls, json_str: str) -> "TaskPayload":
        return cls(**json.loads(json_str))


@dataclass(frozen=True)
class ResultPayload:
    task_id: str
    scan_id: int
    status: str
    execution_time_ms: int
    detections: list[Dict[str, Any]]
    sha256: Optional[str]
    error_message: Optional[str] = None
    output_path: Optional[str] = None

    def to_json(self) -> str:
        return json.dumps(asdict(self))

    @classmethod
    def from_json(cls, json_str: str) -> "ResultPayload":
        return cls(**json.loads(json_str))


class QueueManager:
    """
    Manages AMQP message broker communication with RabbitMQ via pika.
    Gracefully falls back to in-memory/direct mode when broker is unavailable.
    """

    def __init__(
        self,
        host: Optional[str] = None,
        port: int = 5672,
        username: str = "guest",
        password: str = "guest",
        virtual_host: str = "/",
        connection_timeout: float = 2.0,
    ) -> None:
        self.host = host or os.environ.get("RABBITMQ_HOST")
        self.port = int(os.environ.get("RABBITMQ_PORT", port))
        self.username = os.environ.get("RABBITMQ_USER", username)
        self.password = os.environ.get("RABBITMQ_PASSWORD", password)
        self.virtual_host = virtual_host
        self.connection_timeout = connection_timeout
        self._connection = None
        self._channel = None

    def is_available(self) -> bool:
        """Test whether a live RabbitMQ broker is reachable."""
        if not self.host:
            return False
        try:
            import pika
            credentials = pika.PlainCredentials(self.username, self.password)
            parameters = pika.ConnectionParameters(
                host=self.host,
                port=self.port,
                virtual_host=self.virtual_host,
                credentials=credentials,
                connection_attempts=1,
                socket_timeout=self.connection_timeout,
            )
            conn = pika.BlockingConnection(parameters)
            conn.close()
            return True
        except Exception as exc:
            logger.debug("RabbitMQ broker not available at %s:%s: %s", self.host, self.port, exc)
            return False

    def publish_task(self, payload: TaskPayload) -> bool:
        """
        Publish a task to the corresponding category queue.
        Returns True if successfully queued to RabbitMQ, False otherwise.
        """
        routing_key = QUEUE_TASKS_PDF if payload.file_category == "PDF" else QUEUE_TASKS_OOXML
        return self._publish(queue_name=routing_key, body=payload.to_json())

    def publish_result(self, result: ResultPayload) -> bool:
        """Publish a completed sanitization result to the results queue."""
        return self._publish(queue_name=QUEUE_RESULTS, body=result.to_json())

    def _publish(self, queue_name: str, body: str) -> bool:
        if not self.host:
            return False
        try:
            import pika
            credentials = pika.PlainCredentials(self.username, self.password)
            parameters = pika.ConnectionParameters(
                host=self.host,
                port=self.port,
                virtual_host=self.virtual_host,
                credentials=credentials,
                connection_attempts=2,
                socket_timeout=self.connection_timeout,
            )
            with pika.BlockingConnection(parameters) as connection:
                channel = connection.channel()
                channel.queue_declare(queue=queue_name, durable=True)
                channel.basic_publish(
                    exchange="",
                    routing_key=queue_name,
                    body=body.encode("utf-8"),
                    properties=pika.BasicProperties(
                        delivery_mode=2,  # make message persistent
                        content_type="application/json",
                    ),
                )
            return True
        except Exception as exc:
            logger.warning("Failed to publish message to queue '%s': %s", queue_name, exc)
            return False
