"""
structured_logger.py — Structured Logging and Audit Trail Subsystem.

Provides JSON-formatted structured logging for Python standard logging and an
immutable, queryable database audit trail for research metrics and security auditing.
"""

from __future__ import annotations

import json
import logging
import time
import traceback
from datetime import datetime, timezone
from typing import Any, Optional


class StructuredJSONFormatter(logging.Formatter):
    """
    Standard logging formatter that outputs records as single-line JSON objects.
    """

    def format(self, record: logging.LogRecord) -> str:
        log_obj: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }

        # Attach extra structured metadata if present
        for key in ("scan_id", "user_id", "stage", "operation", "execution_time_ms", "status", "ip_address", "metadata"):
            val = getattr(record, key, None)
            if val is not None:
                log_obj[key] = val

        if record.exc_info:
            log_obj["exception"] = self.formatException(record.exc_info)

        return json.dumps(log_obj)


def configure_structured_logging(level: int = logging.INFO) -> None:
    """
    Configures the root logger to use StructuredJSONFormatter for standard output.
    """
    root_logger = logging.getLogger()
    root_logger.setLevel(level)

    # Replace existing handlers if any, or attach JSON handler
    handler_exists = False
    for handler in root_logger.handlers:
        if isinstance(handler.formatter, StructuredJSONFormatter):
            handler_exists = True
            break

    if not handler_exists:
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(StructuredJSONFormatter())
        root_logger.addHandler(console_handler)


def log_audit_event(
    stage: str,
    operation: str,
    scan_id: Optional[int] = None,
    user_id: int = 1,
    execution_time_ms: int = 0,
    severity: str = "INFO",
    status: str = "SUCCESS",
    exception_details: Optional[str] = None,
    metadata: Optional[dict[str, Any]] = None,
    ip_address: Optional[str] = None,
    db: Any = None,
) -> None:
    """
    Emits a structured log event to Python logging AND persists it to the audit_logs database table.
    """
    from db import insert_audit_log

    logger = logging.getLogger(f"audit.{stage}")
    log_level = getattr(logging, severity.upper(), logging.INFO)

    extra = {
        "scan_id": scan_id,
        "user_id": user_id,
        "stage": stage,
        "operation": operation,
        "execution_time_ms": execution_time_ms,
        "status": status,
        "ip_address": ip_address,
        "metadata": metadata,
    }

    msg = f"[{stage}] {operation} status={status} duration={execution_time_ms}ms"
    if exception_details:
        msg += f" error={exception_details}"

    logger.log(log_level, msg, extra=extra)

    # Persist to database audit_logs table
    try:
        insert_audit_log(
            db=db,
            scan_id=scan_id,
            user_id=user_id,
            stage=stage,
            operation=operation,
            execution_time_ms=execution_time_ms,
            severity=severity,
            status=status,
            exception_details=exception_details,
            metadata=metadata,
            ip_address=ip_address,
        )
    except Exception as exc:
        logger.warning(f"Failed to persist audit log to database: {exc}")
