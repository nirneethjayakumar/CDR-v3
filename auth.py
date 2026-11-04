"""
auth.py — User Authentication and Session Management Models.

Implements Flask-Login UserMixin, password hashing with Werkzeug security,
and database-backed user authentication helper functions.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Optional
from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

logger = logging.getLogger(__name__)


class User(UserMixin):
    """
    User entity representing an authenticated account in the CDR platform.
    Implements Flask-Login UserMixin for session lifecycle management.
    """

    def __init__(
        self,
        id: int,
        username: str,
        email: str,
        password_hash: str,
        account_status: str = "ACTIVE",
        created_at: Optional[str | datetime] = None,
        last_login_at: Optional[str | datetime] = None,
        role: str = "USER",
    ):
        self.id = int(id)
        self.username = username
        self.email = email
        self.password_hash = password_hash
        self.account_status = account_status
        self.created_at = created_at
        self.last_login_at = last_login_at
        self.role = role

    @property
    def is_active(self) -> bool:
        """Required by Flask-Login: inactive accounts cannot log in."""
        return self.account_status.upper() == "ACTIVE"

    def get_id(self) -> str:
        """Required by Flask-Login: return unique user ID string."""
        return str(self.id)

    @classmethod
    def from_row(cls, row: Any) -> Optional["User"]:
        """Construct User instance from SQLite/PostgreSQL row factory dict/tuple."""
        if not row:
            return None
        return cls(
            id=row["id"],
            username=row["username"],
            email=row["email"],
            password_hash=row["password_hash"],
            account_status=row["account_status"] if "account_status" in row.keys() else "ACTIVE",
            created_at=row["created_at"] if "created_at" in row.keys() else None,
            last_login_at=row["last_login_at"] if "last_login_at" in row.keys() else None,
            role=row["role"] if "role" in row.keys() else "USER",
        )


def hash_password(password: str) -> str:
    """Generate a secure scrypt/pbkdf2 hash of the given raw password."""
    return generate_password_hash(password, method="scrypt")


def verify_password(stored_hash: str, password: str) -> bool:
    """Verify raw password against stored hash using Werkzeug security."""
    if not stored_hash or not password:
        return False
    return check_password_hash(stored_hash, password)


def create_user(db, username: str, email: str, password: str, role: str = "USER") -> tuple[Optional[User], Optional[str]]:
    """
    Create a new user in the database.
    Returns (User, None) on success or (None, error_message) on failure.
    """
    username = username.strip()
    email = email.strip().lower()

    if not username or not email or not password:
        return None, "All fields (username, email, password) are required."

    if len(password) < 6:
        return None, "Password must be at least 6 characters long."

    existing = db.execute(
        "SELECT id, username, email FROM users WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE",
        (username, email),
    ).fetchone()
    if existing:
        if existing["username"].lower() == username.lower():
            return None, f"Username '{username}' is already taken."
        return None, f"Email address '{email}' is already registered."

    pwd_hash = hash_password(password)

    try:
        cur = db.execute(
            """
            INSERT INTO users (username, email, password_hash, account_status, role)
            VALUES (?, ?, ?, 'ACTIVE', ?)
            """,
            (username, email, pwd_hash, role),
        )
        db.commit()
        try:
            db.execute("PRAGMA wal_checkpoint(PASSIVE);")
        except Exception:
            pass
        user_id = cur.lastrowid
        user = get_user_by_id(db, user_id)
        logger.info("Created new user username=%s id=%s", username, user_id)
        return user, None
    except Exception as exc:
        db.rollback()
        err_msg = str(exc)
        if "UNIQUE constraint failed: users.username" in err_msg or "users.username" in err_msg:
            return None, f"Username '{username}' is already taken."
        if "UNIQUE constraint failed: users.email" in err_msg or "users.email" in err_msg:
            return None, f"Email address '{email}' is already registered."
        logger.exception("User creation failed for username=%s: %s", username, exc)
        return None, "Failed to create account due to a database error."


def authenticate_user(db, username_or_email: str, password: str) -> tuple[Optional[User], Optional[str]]:
    """
    Authenticate a user by username or email.
    Case-insensitive matching for both username and email.
    Returns (User, None) on success or (None, error_message) on failure.
    """
    query_val = username_or_email.strip()
    if not query_val or not password:
        return None, "Invalid username/email or password."

    row = db.execute(
        """
        SELECT * FROM users
        WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE
        LIMIT 1
        """,
        (query_val, query_val.lower()),
    ).fetchone()

    if not row:
        return None, "Invalid username/email or password."

    user = User.from_row(row)
    if not user:
        return None, "User record corrupted."

    if not user.is_active:
        return None, "Account is disabled. Please contact system administrator."

    if not verify_password(user.password_hash, password):
        return None, "Invalid username/email or password."

    update_last_login(db, user.id)
    return user, None


def get_user_by_id(db, user_id: int) -> Optional[User]:
    """Fetch user by primary key ID."""
    row = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return User.from_row(row)


def get_user_by_username(db, username: str) -> Optional[User]:
    """Fetch user by unique username (case-insensitive)."""
    row = db.execute("SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username.strip(),)).fetchone()
    return User.from_row(row)


def update_last_login(db, user_id: int) -> None:
    """Update last_login_at timestamp for authenticated user."""
    try:
        db.execute(
            "UPDATE users SET last_login_at = CURRENT_TIMESTAMP WHERE id = ?",
            (user_id,),
        )
        db.commit()
    except Exception as exc:
        logger.warning("Failed to update last_login_at for user_id=%s: %s", user_id, exc)
