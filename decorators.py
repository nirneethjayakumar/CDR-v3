"""
decorators.py — Authorization and Resource Ownership Verification.

Provides reusable decorators and authorization helper functions to ensure users can only
access, view, download, or mutate resources owned by their authenticated account.
"""

from __future__ import annotations

import functools
import logging
from flask import abort
from flask_login import current_user
from db import get_db, get_user_scan_by_id

logger = logging.getLogger(__name__)


def user_scan_required(f):
    """
    Route decorator for endpoints taking `scan_id`.
    Verifies that the requested scan exists and belongs to `current_user`.
    Injects `scan` parameter into the decorated view function or aborts 404/403.
    """
    @functools.wraps(f)
    def decorated_function(*args, **kwargs):
        scan_id = kwargs.get("scan_id")
        if scan_id is None:
            logger.warning("user_scan_required invoked on route without scan_id parameter")
            abort(400, description="Invalid scan identifier.")

        if not current_user.is_authenticated:
            logger.warning("Unauthenticated request to user_scan_required route")
            abort(401, description="Authentication required.")

        db = get_db()
        try:
            scan = get_user_scan_by_id(db, scan_id, current_user.id)
            if not scan:
                logger.warning(
                    "Unauthorized scan access attempt scan_id=%s by user_id=%s",
                    scan_id,
                    current_user.id,
                )
                abort(404, description="Scan record not found or access denied.")
            kwargs["scan_row"] = scan
        finally:
            db.close()

        return f(*args, **kwargs)

    return decorated_function


def verify_scan_ownership(db, scan_id: int, user_id: int):
    """
    Verify scan ownership programmatically in non-decorator contexts.
    Returns the scan row if owned by user_id, or aborts with 404.
    """
    scan = get_user_scan_by_id(db, scan_id, user_id)
    if not scan:
        logger.warning("Ownership check failed for scan_id=%s user_id=%s", scan_id, user_id)
        abort(404, description="Scan record not found or access denied.")
    return scan
