"""
rate_limiter.py — Configurable and Extensible Rate Limiting & Resource Protection Subsystem.

Provides thread-safe sliding window rate limiting, request burst control, concurrent scan tracking,
and configurable storage abstraction suitable for single-node in-memory storage or future
distributed deployments (e.g. Redis).
"""

from __future__ import annotations

import abc
import functools
import os
import threading
import time
from collections import defaultdict
from dataclasses import dataclass
from typing import Callable, Optional

from flask import jsonify, make_response, request
from flask_login import current_user
from structured_logger import log_audit_event


@dataclass
class RateLimiterConfig:
    """
    Configuration settings for rate limiting and resource throttling.
    Can be overridden via environment variables.
    """
    default_limit: int = int(os.environ.get("CDR_RATE_LIMIT_DEFAULT", "60"))
    default_window_sec: int = int(os.environ.get("CDR_RATE_LIMIT_WINDOW", "60"))
    upload_limit: int = int(os.environ.get("CDR_RATE_LIMIT_UPLOAD", "20"))
    login_limit: int = int(os.environ.get("CDR_RATE_LIMIT_LOGIN", "5"))
    burst_limit: int = int(os.environ.get("CDR_RATE_LIMIT_BURST", "10"))
    max_concurrent_scans_per_user: int = int(os.environ.get("CDR_MAX_CONCURRENT_SCANS", "5"))


class RateLimiterStorage(abc.ABC):
    """
    Abstract storage backend for rate limiting. Allows plugging in Redis or Memcached
    for future distributed deployments.
    """

    @abc.abstractmethod
    def is_allowed(
        self, route_name: str, client_id: str, limit: int, window_sec: int, burst_limit: Optional[int] = None
    ) -> tuple[bool, int, int]:
        """Returns (allowed, current_request_count, retry_after_seconds)."""
        pass

    @abc.abstractmethod
    def acquire_concurrent(self, client_id: str, max_concurrent: int) -> bool:
        """Acquires a concurrency slot for client_id. Returns True if permitted."""
        pass

    @abc.abstractmethod
    def release_concurrent(self, client_id: str) -> None:
        """Releases a concurrency slot for client_id."""
        pass

    @abc.abstractmethod
    def clear(self) -> None:
        """Clears all stored state."""
        pass


class InMemoryRateLimiterStorage(RateLimiterStorage):
    """
    Thread-safe sliding window in-memory rate limiter storage.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # Map: route_name -> client_id -> list of float timestamps
        self._requests: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))
        # Map: client_id -> active concurrent scan count
        self._concurrent: dict[str, int] = defaultdict(int)

    def is_allowed(
        self, route_name: str, client_id: str, limit: int, window_sec: int, burst_limit: Optional[int] = None
    ) -> tuple[bool, int, int]:
        now = time.time()
        cutoff = now - window_sec
        burst_cutoff = now - 1.0  # 1-second burst window check

        with self._lock:
            timestamps = self._requests[route_name][client_id]
            valid_timestamps = [t for t in timestamps if t > cutoff]
            self._requests[route_name][client_id] = valid_timestamps

            # Check 1-second burst limit if configured
            if burst_limit is not None and burst_limit > 0:
                recent_burst_count = sum(1 for t in valid_timestamps if t > burst_cutoff)
                if recent_burst_count >= burst_limit:
                    return False, len(valid_timestamps), 1

            if len(valid_timestamps) >= limit:
                oldest = valid_timestamps[0]
                retry_after = int(max(1, window_sec - (now - oldest)))
                return False, len(valid_timestamps), retry_after

            valid_timestamps.append(now)
            return True, len(valid_timestamps), 0

    def acquire_concurrent(self, client_id: str, max_concurrent: int) -> bool:
        with self._lock:
            current = self._concurrent[client_id]
            if current >= max_concurrent:
                return False
            self._concurrent[client_id] = current + 1
            return True

    def release_concurrent(self, client_id: str) -> None:
        with self._lock:
            current = self._concurrent[client_id]
            if current > 0:
                self._concurrent[client_id] = current - 1

    def clear(self) -> None:
        with self._lock:
            self._requests.clear()
            self._concurrent.clear()


# Backward compatibility alias
InMemoryRateLimiter = InMemoryRateLimiterStorage


# Default global instance
config = RateLimiterConfig()
storage: RateLimiterStorage = InMemoryRateLimiterStorage()


def rate_limit(
    limit: Optional[int] = None,
    window_sec: Optional[int] = None,
    burst_limit: Optional[int] = None,
    key_prefix: Optional[str] = None,
):
    """
    Configurable Flask route decorator enforcing rate limiting and burst protection.
    """

    def decorator(f: Callable):
        @functools.wraps(f)
        def decorated_function(*args, **kwargs):
            eff_limit = limit if limit is not None else config.default_limit
            eff_window = window_sec if window_sec is not None else config.default_window_sec
            eff_burst = burst_limit if burst_limit is not None else config.burst_limit

            route_key = key_prefix or f"{request.endpoint or f.__name__}"

            if current_user and current_user.is_authenticated:
                client_id = f"user_{current_user.id}"
                user_id = current_user.id
            else:
                client_id = f"ip_{request.remote_addr or 'unknown'}"
                user_id = 0

            allowed, current_count, retry_after = storage.is_allowed(
                route_name=route_key,
                client_id=client_id,
                limit=eff_limit,
                window_sec=eff_window,
                burst_limit=eff_burst,
            )

            if not allowed:
                log_audit_event(
                    stage="RATE_LIMITING",
                    operation="RATE_LIMIT_EXCEEDED",
                    user_id=user_id,
                    severity="WARNING",
                    status="FAILED",
                    exception_details=f"Rate limit exceeded: {current_count}/{eff_limit} per {eff_window}s",
                    metadata={
                        "endpoint": request.endpoint,
                        "client_id": client_id,
                        "limit": eff_limit,
                        "window_sec": eff_window,
                        "retry_after": retry_after,
                    },
                    ip_address=request.remote_addr,
                )

                if request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.is_json:
                    resp = make_response(
                        jsonify(
                            {
                                "error": "TOO_MANY_REQUESTS",
                                "message": f"Rate limit exceeded. Please try again in {retry_after} seconds.",
                                "retry_after": retry_after,
                            }
                        ),
                        429,
                    )
                    resp.headers["Retry-After"] = str(retry_after)
                    return resp

                from flask import flash, redirect, url_for
                flash(f"Rate limit exceeded. Please wait {retry_after} seconds before trying again.", "error")
                return redirect(request.referrer or url_for("dashboard"))

            return f(*args, **kwargs)

        return decorated_function

    return decorator
