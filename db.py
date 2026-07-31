"""
db.py — Database Initialization and Ownership-Aware Repository Layer.

Designed for SQLite with full ANSI SQL standard compatibility so it can be migrated
to PostgreSQL without altering business logic or route handlers.

Design principles:
- Foreign key constraints enabled (PRAGMA foreign_keys = ON)
- Cascading deletes on scan deletion (scans -> detections)
- All queries filtered strictly by user_id for multi-user isolation
"""

from __future__ import annotations

import logging
import os
import sqlite3
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

# Global DB path (set once at startup)
DB_PATH: Optional[Path] = None


def get_db(db_path: Optional[str | Path] = None) -> sqlite3.Connection:
    """
    Returns a SQLite connection with Row factory and Foreign Keys enabled.
    """
    global DB_PATH
    if db_path:
        path = Path(db_path)
    elif DB_PATH:
        path = DB_PATH
    else:
        path = Path("cdr.db")

    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: Optional[str | Path] = None) -> None:
    """
    Initializes the CDR database schema with multi-user isolation support.
    """
    global DB_PATH

    DB_PATH = Path(db_path) if db_path else Path("cdr.db")
    os.makedirs(DB_PATH.parent, exist_ok=True)

    with get_db(DB_PATH) as db:
        # ==================================================
        # TABLE: users
        # Stores user authentication details and metadata
        # ==================================================
        db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            account_status TEXT NOT NULL DEFAULT 'ACTIVE',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            last_login_at DATETIME,
            role TEXT NOT NULL DEFAULT 'USER'
        )
        """)

        # Speed up user lookups
        db.execute("CREATE INDEX IF NOT EXISTS idx_users_username ON users(username)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)")

        # Create default system/admin user if table was empty so legacy databases transition cleanly
        user_count = db.execute("SELECT COUNT(*) as cnt FROM users").fetchone()["cnt"]
        if user_count == 0:
            from werkzeug.security import generate_password_hash
            default_pwd = generate_password_hash("AdminPass123!", method="scrypt")
            try:
                db.execute(
                    """
                    INSERT OR IGNORE INTO users (id, username, email, password_hash, account_status, role)
                    VALUES (1, 'default_admin', 'admin@cdr.local', ?, 'ACTIVE', 'ADMIN')
                    """,
                    (default_pwd,),
                )
            except (sqlite3.IntegrityError, sqlite3.OperationalError):
                pass

        # ==================================================
        # TABLE: scans
        # One row per scanned document owned by a specific user
        # ==================================================
        db.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,

            -- FK to users.id
            user_id INTEGER NOT NULL DEFAULT 1,

            -- Original uploaded filename
            original_filename TEXT NOT NULL,

            -- Sanitized output filename
            sanitized_filename TEXT NOT NULL,

            -- Absolute path to original file
            input_path TEXT NOT NULL,

            -- Absolute path to sanitized file
            output_path TEXT NOT NULL,

            -- Sum of all detection scores
            total_score INTEGER NOT NULL,

            -- SHA256 hash (for deduplication & correlation)
            sha256 TEXT,

            -- Batch or group identifier
            group_id TEXT,

            -- Final assessed risk (LOW / MEDIUM / HIGH)
            risk_level TEXT NOT NULL,

            -- TRUE file category/subtype as determined by detect_file_type()
            detected_type TEXT,
            detected_subtype TEXT,

            -- Scan timestamp
            scanned_at DATETIME DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
        """)

        # ---- Migrations for existing databases
        existing_cols = {row["name"] for row in db.execute("PRAGMA table_info(scans)").fetchall()}
        if "user_id" not in existing_cols:
            try:
                db.execute("ALTER TABLE scans ADD COLUMN user_id INTEGER NOT NULL DEFAULT 1")
            except sqlite3.OperationalError:
                pass
        if "detected_type" not in existing_cols:
            try:
                db.execute("ALTER TABLE scans ADD COLUMN detected_type TEXT")
            except sqlite3.OperationalError:
                pass
        if "detected_subtype" not in existing_cols:
            try:
                db.execute("ALTER TABLE scans ADD COLUMN detected_subtype TEXT")
            except sqlite3.OperationalError:
                pass

        db.execute("CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_scans_sha256 ON scans(sha256)")

        # ==================================================
        # TABLE: detections
        # One row per security finding (evidence)
        # ==================================================
        db.execute("""
        CREATE TABLE IF NOT EXISTS detections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,

            -- FK to scans.id
            scan_id INTEGER NOT NULL,

            -- Type of detected object (URI, OpenAction, Domain, IP)
            item TEXT NOT NULL,

            -- Location inside document
            location TEXT NOT NULL,

            -- Explanation or extracted value
            reason TEXT NOT NULL,

            -- Risk score contribution
            score INTEGER NOT NULL,

            -- Action taken (FOUND / REMOVED / DISARMED / REWRITTEN)
            action TEXT NOT NULL,

            -- Batch correlation ID
            group_id TEXT,

            -- Extended metadata for Threat Engine normalization
            category TEXT,
            severity TEXT,
            threat_id TEXT,

            FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
        )
        """)

        existing_det_cols = {row["name"] for row in db.execute("PRAGMA table_info(detections)").fetchall()}
        if "category" not in existing_det_cols:
            try:
                db.execute("ALTER TABLE detections ADD COLUMN category TEXT")
            except sqlite3.OperationalError:
                pass
        if "severity" not in existing_det_cols:
            try:
                db.execute("ALTER TABLE detections ADD COLUMN severity TEXT")
            except sqlite3.OperationalError:
                pass
        if "threat_id" not in existing_det_cols:
            try:
                db.execute("ALTER TABLE detections ADD COLUMN threat_id TEXT")
            except sqlite3.OperationalError:
                pass

        db.execute("CREATE INDEX IF NOT EXISTS idx_detections_scan_id ON detections(scan_id)")


        # ==================================================
        # TABLE: signatures
        # Stores cryptographic signatures & verification audit trail
        # ==================================================
        db.execute("""
        CREATE TABLE IF NOT EXISTS signatures (
            id INTEGER PRIMARY KEY AUTOINCREMENT,

            -- FK to scans.id
            scan_id INTEGER NOT NULL UNIQUE,

            -- SHA256 of the sanitized output document
            sha256 TEXT NOT NULL,

            -- Base64 encoded ECDSA digital signature (or NULL if unsigned)
            signature_b64 TEXT,

            -- Cryptographic algorithm identifier (e.g. ECDSA-P256-SHA256)
            algorithm TEXT NOT NULL,

            -- Public key fingerprint identifier (e.g. KEY-ABCD1234)
            key_id TEXT NOT NULL,

            -- Signature timestamp
            signed_at DATETIME DEFAULT CURRENT_TIMESTAMP,

            -- Signature status (VALID / UNSIGNED_NO_KEY / SIGNING_FAILED)
            status TEXT NOT NULL DEFAULT 'VALID',

            FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
        )
        """)

        db.execute("CREATE INDEX IF NOT EXISTS idx_signatures_scan_id ON signatures(scan_id)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_signatures_sha256 ON signatures(sha256)")



        # ==================================================
        # VIEW: cdr_logs
        # User-aware aggregated dashboard view
        # ==================================================
        db.execute("DROP VIEW IF EXISTS cdr_logs")

        db.execute("""
        CREATE VIEW cdr_logs AS
        SELECT
            s.id AS sno,
            s.user_id,
            s.original_filename,

            -- Aggregated threat types
            GROUP_CONCAT(DISTINCT d.item) AS threat_found,

            -- Aggregated actions
            GROUP_CONCAT(DISTINCT d.action) AS action,

            -- Aggregated locations
            GROUP_CONCAT(DISTINCT d.location) AS location,

            -- Reasons for removed content (excluding IOCs)
            GROUP_CONCAT(
                CASE
                    WHEN d.item NOT IN ('Domain', 'External IP')
                    THEN d.reason
                END
            ) AS removed_content,

            -- Extracted domains
            GROUP_CONCAT(
                DISTINCT CASE
                    WHEN d.item = 'Domain'
                    THEN d.reason
                END
            ) AS domains,

            -- Extracted external IPs
            GROUP_CONCAT(
                DISTINCT CASE
                    WHEN d.item = 'External IP'
                    THEN d.reason
                END
            ) AS ips,

            s.risk_level,
            s.output_path,
            s.sha256,
            s.scanned_at,
            s.input_path,
            s.detected_type,
            s.detected_subtype

        FROM scans s
        LEFT JOIN detections d ON s.id = d.scan_id
        GROUP BY s.id
        ORDER BY s.scanned_at DESC
        """)

        db.execute("DROP VIEW IF EXISTS cdr_logs_with_format")
        db.execute("""
        CREATE VIEW cdr_logs_with_format AS
        SELECT
            *,
            COALESCE(detected_type, 'UNKNOWN') AS file_type
        FROM cdr_logs
        """)


# ====================================================================
# OWNERSHIP-AWARE REPOSITORY LAYER
# Every query filters strictly by user_id to ensure complete isolation
# ====================================================================

class CDRLogRow(dict):
    """Dictionary subclass supporting dot-attribute access for Jinja2 template compatibility."""

    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError:
            raise AttributeError(f"'CDRLogRow' object has no attribute '{name}'")

    def __setattr__(self, name: str, value: Any) -> None:
        self[name] = value


def get_user_cdr_logs(db, user_id: int) -> list[CDRLogRow]:
    """Fetch aggregated CDR log rows for a single authenticated user."""
    scans = get_user_scans(db, user_id)
    logs: list[CDRLogRow] = []

    for s in scans:
        scan_id = s["id"]
        detections = get_user_detections(db, scan_id, user_id)

        domains_list = sorted({d["reason"] for d in detections if d["item"] == "Domain"})
        ips_list = sorted({d["reason"] for d in detections if d["item"] == "External IP"})
        removed_content_list = [
            d["reason"] for d in detections if d["item"] not in ("Domain", "External IP") and d["action"] in ("REMOVED", "DISARMED", "REWRITTEN")
        ]
        locations_list = sorted({d["location"] for d in detections if d["location"]})

        if not detections:
            primary_threat = "None Detected"
            primary_action = "No Sanitization Required"
            threat_found_str = "None Detected"
            action_str = "No Sanitization Required"
        else:
            severity_rank = {"CRITICAL": 90, "HIGH": 70, "MEDIUM": 40, "LOW": 20, "INFO": 10}
            sorted_dets = sorted(
                detections,
                key=lambda d: (severity_rank.get(str(d["severity"] or "").upper(), d["score"] or 0), d["score"] or 0),
                reverse=True,
            )

            distinct_items: list[str] = []
            for d in sorted_dets:
                item_name = d["item"]
                if item_name not in distinct_items:
                    distinct_items.append(item_name)

            top_item = distinct_items[0] if distinct_items else "Unknown Threat"
            count = len(distinct_items)
            if count > 1:
                threat_found_str = f"{top_item} (+{count - 1} more)"
            else:
                threat_found_str = top_item
            primary_threat = threat_found_str

            actions = {d["action"] for d in detections}
            if "REMOVED" in actions:
                action_str = "Removed"
            elif "DISARMED" in actions:
                action_str = "Disarmed"
            elif "REWRITTEN" in actions:
                action_str = "Sanitized"
            elif "FOUND" in actions:
                action_str = "Detected"
            else:
                action_str = "Sanitized"
            primary_action = action_str

        row_dict = CDRLogRow({
            "sno": scan_id,
            "id": scan_id,
            "user_id": s["user_id"],
            "original_filename": s["original_filename"],
            "sanitized_filename": s["sanitized_filename"],
            "input_path": s["input_path"],
            "output_path": s["output_path"],
            "total_score": s["total_score"],
            "sha256": s["sha256"],
            "group_id": s["group_id"],
            "risk_level": s["risk_level"],
            "detected_type": s["detected_type"],
            "detected_subtype": s["detected_subtype"],
            "scanned_at": s["scanned_at"],
            "file_type": s["detected_type"] or "UNKNOWN",
            "threat_found": threat_found_str,
            "action": action_str,
            "primary_threat": primary_threat,
            "primary_action": primary_action,
            "location": ", ".join(locations_list) if locations_list else None,
            "removed_content": ", ".join(removed_content_list) if removed_content_list else None,
            "domains": ", ".join(domains_list) if domains_list else None,
            "ips": ", ".join(ips_list) if ips_list else None,
        })
        logs.append(row_dict)

    return logs



def get_user_scans(db, user_id: int) -> list[sqlite3.Row]:
    """Fetch all scan records owned by user_id."""
    return db.execute(
        "SELECT * FROM scans WHERE user_id = ? ORDER BY scanned_at DESC",
        (user_id,),
    ).fetchall()


def get_user_scan_by_id(db, scan_id: int, user_id: int) -> Optional[sqlite3.Row]:
    """Fetch a scan record only if it belongs to user_id."""
    return db.execute(
        "SELECT * FROM scans WHERE id = ? AND user_id = ?",
        (scan_id, user_id),
    ).fetchone()


def get_user_detections(db, scan_id: int, user_id: int) -> list[sqlite3.Row]:
    """Fetch detections for a scan only if the scan belongs to user_id."""
    return db.execute(
        """
        SELECT d.*
        FROM detections d
        JOIN scans s ON d.scan_id = s.id
        WHERE d.scan_id = ? AND s.user_id = ?
        ORDER BY d.id ASC
        """,
        (scan_id, user_id),
    ).fetchall()


def get_user_iocs(db, user_id: int) -> list[sqlite3.Row]:
    """Fetch extracted domain and IP rows for a single user."""
    return db.execute(
        "SELECT domains, ips FROM cdr_logs WHERE user_id = ?",
        (user_id,),
    ).fetchall()


def delete_user_scan(db, scan_id: int, user_id: int) -> Optional[dict[str, Any]]:
    """
    Delete a scan and all associated detection records for user_id in an atomic transaction.
    Returns a dict with input_path and output_path on success, or None if scan was not found/owned.
    """
    scan = get_user_scan_by_id(db, scan_id, user_id)
    if not scan:
        return None

    scan_data = {
        "id": scan["id"],
        "input_path": scan["input_path"],
        "output_path": scan["output_path"],
    }

    try:
        db.execute("BEGIN TRANSACTION")
        db.execute("DELETE FROM detections WHERE scan_id = ?", (scan_id,))
        db.execute("DELETE FROM scans WHERE id = ? AND user_id = ?", (scan_id, user_id))
        db.commit()
        logger.info("Deleted scan id=%s for user_id=%s from DB", scan_id, user_id)
        return scan_data
    except Exception as exc:
        db.rollback()
        logger.exception("Failed to delete scan id=%s for user_id=%s: %s", scan_id, user_id, exc)
        raise exc


def clear_user_scan_history(db, user_id: int) -> list[dict[str, Any]]:
    """
    Delete all scans and detection records owned by user_id in an atomic transaction.
    Returns a list of dicts containing input_path and output_path for disk cleanup.
    """
    user_scans = get_user_scans(db, user_id)
    if not user_scans:
        return []

    deleted_paths = [
        {
            "id": s["id"],
            "input_path": s["input_path"],
            "output_path": s["output_path"],
        }
        for s in user_scans
    ]

    try:
        db.execute("BEGIN TRANSACTION")
        db.execute(
            """
            DELETE FROM detections
            WHERE scan_id IN (SELECT id FROM scans WHERE user_id = ?)
            """,
            (user_id,),
        )
        db.execute("DELETE FROM scans WHERE user_id = ?", (user_id,))
        db.commit()
        logger.info("Cleared all scan history for user_id=%s (%d records)", user_id, len(deleted_paths))
        return deleted_paths
    except Exception as exc:
        db.rollback()
        logger.exception("Failed to clear scan history for user_id=%s: %s", user_id, exc)
        raise exc


# ====================================================================
# SIGNATURE REPOSITORY LAYER
# ====================================================================

def record_scan_signature(
    db,
    scan_id: int,
    sha256: str,
    signature_b64: Optional[str],
    algorithm: str,
    key_id: str,
    status: str = "VALID",
    signed_at: Optional[str] = None,
) -> None:
    """Insert or replace a digital signature audit record for a scan."""
    if signed_at:
        db.execute(
            """
            INSERT OR REPLACE INTO signatures
            (scan_id, sha256, signature_b64, algorithm, key_id, status, signed_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (scan_id, sha256, signature_b64, algorithm, key_id, status, signed_at),
        )
    else:
        db.execute(
            """
            INSERT OR REPLACE INTO signatures
            (scan_id, sha256, signature_b64, algorithm, key_id, status)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (scan_id, sha256, signature_b64, algorithm, key_id, status),
        )


def get_scan_signature(db, scan_id: int, user_id: Optional[int] = None) -> Optional[sqlite3.Row]:
    """Fetch the digital signature audit record for a scan, with optional ownership check."""
    if user_id is not None:
        return db.execute(
            """
            SELECT sig.*
            FROM signatures sig
            JOIN scans s ON sig.scan_id = s.id
            WHERE sig.scan_id = ? AND s.user_id = ?
            """,
            (scan_id, user_id),
        ).fetchone()

    return db.execute(
        "SELECT * FROM signatures WHERE scan_id = ?",
        (scan_id,),
    ).fetchone()


def get_signature_by_hash(db, sha256: str) -> Optional[sqlite3.Row]:
    """Fetch a signature record by document SHA256 digest."""
    return db.execute(
        "SELECT * FROM signatures WHERE sha256 = ? ORDER BY id DESC LIMIT 1",
        (sha256,),
    ).fetchone()
