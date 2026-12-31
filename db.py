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


def get_default_db_path() -> Path:
    """Return the canonical database path inside the application data directory."""
    from workspace import get_base_dir
    return get_base_dir() / "db" / "cdr.db"


def get_db(db_path: Optional[str | Path] = None) -> sqlite3.Connection:
    """
    Returns a SQLite connection with Row factory, timeout, and Foreign Keys enabled.
    """
    global DB_PATH
    if db_path:
        path = Path(db_path)
    elif DB_PATH:
        path = DB_PATH
    else:
        path = get_default_db_path()
        DB_PATH = path

    os.makedirs(path.parent, exist_ok=True)
    conn = sqlite3.connect(path, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 30000;")
    return conn


def init_db(db_path: Optional[str | Path] = None) -> None:
    """
    Initializes the CDR database schema with multi-user isolation support.
    """
    global DB_PATH

    DB_PATH = Path(db_path) if db_path else get_default_db_path()
    os.makedirs(DB_PATH.parent, exist_ok=True)

    db = get_db(DB_PATH)
    try:
        # Configure persistent WAL journal mode once during schema initialization
        # rather than on every connection (reduces lock contention under concurrency).
        try:
            db.execute("PRAGMA journal_mode = WAL;")
            db.execute("PRAGMA synchronous = NORMAL;")
        except Exception as exc:
            logger.warning("Failed to configure SQLite WAL mode on %s: %s", DB_PATH, exc)

        # ==================================================
        # TABLE: users
        # Stores user authentication details and metadata
        # ==================================================
        db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL COLLATE NOCASE,
            email TEXT UNIQUE NOT NULL COLLATE NOCASE,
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

        # Initial admin bootstrap is on standby by default (no hardcoded password).
        # An administrator account is only created automatically when
        # CDR_INITIAL_ADMIN_PASSWORD is explicitly provided in the environment.
        user_count = db.execute("SELECT COUNT(*) as cnt FROM users").fetchone()["cnt"]
        init_admin_password = os.environ.get("CDR_INITIAL_ADMIN_PASSWORD", "").strip()
        if user_count == 0 and init_admin_password:
            from werkzeug.security import generate_password_hash
            admin_username = os.environ.get("CDR_INITIAL_ADMIN_USERNAME", "default_admin").strip() or "default_admin"
            admin_email = os.environ.get("CDR_INITIAL_ADMIN_EMAIL", "admin@cdr.local").strip() or "admin@cdr.local"
            admin_pwd_hash = generate_password_hash(init_admin_password, method="scrypt")
            try:
                db.execute(
                    """
                    INSERT OR IGNORE INTO users (username, email, password_hash, account_status, role)
                    VALUES (?, ?, ?, 'ACTIVE', 'ADMIN')
                    """,
                    (admin_username, admin_email, admin_pwd_hash),
                )
                logger.info("Bootstrapped initial ADMIN account username=%s from environment.", admin_username)
            except (sqlite3.IntegrityError, sqlite3.OperationalError) as exc:
                logger.warning("Initial admin bootstrap skipped: %s", exc)
        elif user_count == 0:
            logger.info(
                "Initial admin bootstrap is on standby (CDR_INITIAL_ADMIN_PASSWORD not set). "
                "No default admin account created."
            )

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
        if "status" not in existing_cols:
            try:
                db.execute("ALTER TABLE scans ADD COLUMN status TEXT NOT NULL DEFAULT 'COMPLETED'")
            except sqlite3.OperationalError:
                pass
        if "current_stage" not in existing_cols:
            try:
                db.execute("ALTER TABLE scans ADD COLUMN current_stage TEXT DEFAULT 'COMPLETED'")
            except sqlite3.OperationalError:
                pass
        if "error_message" not in existing_cols:
            try:
                db.execute("ALTER TABLE scans ADD COLUMN error_message TEXT")
            except sqlite3.OperationalError:
                pass
        if "created_at" not in existing_cols:
            try:
                db.execute("ALTER TABLE scans ADD COLUMN created_at DATETIME DEFAULT CURRENT_TIMESTAMP")
            except sqlite3.OperationalError:
                pass
        if "updated_at" not in existing_cols:
            try:
                db.execute("ALTER TABLE scans ADD COLUMN updated_at DATETIME DEFAULT CURRENT_TIMESTAMP")
            except sqlite3.OperationalError:
                pass
        if "duration_ms" not in existing_cols:
            try:
                db.execute("ALTER TABLE scans ADD COLUMN duration_ms INTEGER DEFAULT 0")
            except sqlite3.OperationalError:
                pass
        if "provenance_json" not in existing_cols:
            try:
                db.execute("ALTER TABLE scans ADD COLUMN provenance_json TEXT")
            except sqlite3.OperationalError:
                pass
        if "yara_rules" not in existing_cols:
            try:
                db.execute("ALTER TABLE scans ADD COLUMN yara_rules TEXT")
            except sqlite3.OperationalError:
                pass

        db.execute("CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_scans_sha256 ON scans(sha256)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status)")

        # ==================================================
        # TABLE: scan_stages
        # Stores granular lifecycle stages & metrics per scan
        # ==================================================
        db.execute("""
        CREATE TABLE IF NOT EXISTS scan_stages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            stage_name TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'IN_PROGRESS',
            started_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            completed_at DATETIME,
            duration_ms INTEGER DEFAULT 0,
            error_message TEXT,
            metadata_json TEXT,
            FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
        )
        """)

        db.execute("CREATE INDEX IF NOT EXISTS idx_scan_stages_scan_id ON scan_stages(scan_id)")

        # ==================================================
        # TABLE: audit_logs
        # Structured immutable audit trail for security and analytics
        # ==================================================
        db.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER,
            user_id INTEGER NOT NULL DEFAULT 1,
            stage TEXT NOT NULL,
            operation TEXT NOT NULL,
            execution_time_ms INTEGER DEFAULT 0,
            severity TEXT NOT NULL DEFAULT 'INFO',
            status TEXT NOT NULL DEFAULT 'SUCCESS',
            exception_details TEXT,
            metadata_json TEXT,
            ip_address TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
        """)

        db.execute("CREATE INDEX IF NOT EXISTS idx_audit_logs_scan_id ON audit_logs(scan_id)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs(user_id)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp)")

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
        # TABLE: ioc_reputation
        # Stores reputation metadata for threat indicators
        # ==================================================
        db.execute("""
        CREATE TABLE IF NOT EXISTS ioc_reputation (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ioc_value TEXT UNIQUE NOT NULL,
            ioc_type TEXT NOT NULL,
            reputation_status TEXT NOT NULL DEFAULT 'UNKNOWN',
            reputation_score INTEGER DEFAULT 0,
            last_checked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            notes_json TEXT
        )
        """)

        db.execute("CREATE INDEX IF NOT EXISTS idx_ioc_rep_val ON ioc_reputation(ioc_value)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_ioc_rep_type ON ioc_reputation(ioc_type)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_ioc_rep_status ON ioc_reputation(reputation_status)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_detections_item ON detections(item)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_detections_reason ON detections(reason)")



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

        db.commit()

        # Passive WAL checkpoint to ensure all initialization is flushed to disk
        try:
            db.execute("PRAGMA wal_checkpoint(PASSIVE);")
        except Exception:
            pass
    finally:
        db.close()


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

            actions = {str(d["action"] or "").upper() for d in detections}
            if any("QUARANTINE" in a or "BLOCK" in a for a in actions):
                action_str = "Quarantined / Blocked"
            elif "REMOVED" in actions:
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
            "status": s["status"] if "status" in s.keys() and s["status"] else "COMPLETED",
            "current_stage": s["current_stage"] if "current_stage" in s.keys() and s["current_stage"] else "COMPLETED",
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


# ====================================================================
# PERSISTENT LIFECYCLE REPOSITORY LAYER
# ====================================================================

def create_initial_scan(
    db,
    user_id: int,
    original_filename: str,
    input_path: str,
) -> int:
    """
    Creates an immediate persistent scan record with 'CREATED' status before processing begins.
    """
    cursor = db.execute(
        """
        INSERT INTO scans (
            user_id, original_filename, sanitized_filename, input_path,
            output_path, total_score, risk_level, status, current_stage
        )
        VALUES (?, ?, '', ?, '', 0, 'PENDING', 'CREATED', 'INITIALIZATION')
        """,
        (user_id, original_filename, input_path),
    )
    return cursor.lastrowid


def record_stage_start(db, scan_id: int, stage_name: str) -> int:
    """
    Records the start of an intermediate processing stage.
    """
    cursor = db.execute(
        """
        INSERT INTO scan_stages (scan_id, stage_name, status, started_at)
        VALUES (?, ?, 'IN_PROGRESS', CURRENT_TIMESTAMP)
        """,
        (scan_id, stage_name),
    )
    db.execute(
        "UPDATE scans SET current_stage = ?, status = 'PROCESSING', updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        (stage_name, scan_id),
    )
    return cursor.lastrowid


def record_stage_end(
    db,
    stage_id: int,
    status: str = "COMPLETED",
    error_message: Optional[str] = None,
    metadata: Optional[dict[str, Any]] = None,
    duration_ms: int = 0,
) -> None:
    """
    Records the completion or failure of an intermediate processing stage.
    """
    import json
    metadata_json = json.dumps(metadata) if metadata else None
    db.execute(
        """
        UPDATE scan_stages
        SET status = ?, completed_at = CURRENT_TIMESTAMP, duration_ms = ?, error_message = ?, metadata_json = ?
        WHERE id = ?
        """,
        (status, duration_ms, error_message, metadata_json, stage_id),
    )


def update_scan_lifecycle(
    db,
    scan_id: int,
    status: str,
    current_stage: str,
    total_score: Optional[int] = None,
    risk_level: Optional[str] = None,
    output_path: Optional[str] = None,
    sanitized_filename: Optional[str] = None,
    sha256: Optional[str] = None,
    detected_type: Optional[str] = None,
    detected_subtype: Optional[str] = None,
    error_message: Optional[str] = None,
    duration_ms: Optional[int] = None,
) -> None:
    """
    Updates the overall scan status, stage, risk level, output paths, and execution metrics.
    """
    query = """
        UPDATE scans
        SET status = ?,
            current_stage = ?,
            updated_at = CURRENT_TIMESTAMP
    """
    params: list[Any] = [status, current_stage]

    if total_score is not None:
        query += ", total_score = ?"
        params.append(total_score)
    if risk_level is not None:
        query += ", risk_level = ?"
        params.append(risk_level)
    if output_path is not None:
        query += ", output_path = ?"
        params.append(output_path)
    if sanitized_filename is not None:
        query += ", sanitized_filename = ?"
        params.append(sanitized_filename)
    if sha256 is not None:
        query += ", sha256 = ?"
        params.append(sha256)
    if detected_type is not None:
        query += ", detected_type = ?"
        params.append(detected_type)
    if detected_subtype is not None:
        query += ", detected_subtype = ?"
        params.append(detected_subtype)
    if error_message is not None:
        query += ", error_message = ?"
        params.append(error_message)
    if duration_ms is not None:
        query += ", duration_ms = ?"
        params.append(duration_ms)

    query += " WHERE id = ?"
    params.append(scan_id)

    db.execute(query, params)


def insert_audit_log(
    db: Any = None,
    scan_id: Optional[int] = None,
    user_id: int = 1,
    stage: str = "SYSTEM",
    operation: str = "UNKNOWN",
    execution_time_ms: int = 0,
    severity: str = "INFO",
    status: str = "SUCCESS",
    exception_details: Optional[str] = None,
    metadata: Optional[dict[str, Any]] = None,
    ip_address: Optional[str] = None,
) -> None:
    """
    Inserts a structured audit trail event into audit_logs.
    """
    import json
    metadata_json = json.dumps(metadata) if metadata else None

    close_after = False
    if db is None:
        db = get_db()
        close_after = True

    try:
        db.execute(
            """
            INSERT INTO audit_logs (
                scan_id, user_id, stage, operation, execution_time_ms,
                severity, status, exception_details, metadata_json, ip_address
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                user_id,
                stage,
                operation,
                execution_time_ms,
                severity,
                status,
                exception_details,
                metadata_json,
                ip_address,
            ),
        )
        db.commit()
    finally:
        if close_after:
            db.close()


def get_user_audit_logs(db, user_id: int, limit: int = 100, offset: int = 0) -> list[sqlite3.Row]:
    """
    Fetch queryable audit logs for a specific user.
    """
    return db.execute(
        """
        SELECT * FROM audit_logs
        WHERE user_id = ?
        ORDER BY timestamp DESC
        LIMIT ? OFFSET ?
        """,
        (user_id, limit, offset),
    ).fetchall()


def clear_user_audit_logs(db, user_id: int) -> int:
    """
    Clears all audit log entries for a single user.
    Returns count of deleted log entries.
    """
    cursor = db.execute("DELETE FROM audit_logs WHERE user_id = ?", (user_id,))
    deleted_count = cursor.rowcount
    db.commit()
    return deleted_count


def get_scan_stages(db, scan_id: int, user_id: Optional[int] = None) -> list[sqlite3.Row]:
    """
    Fetch all recorded stage executions for a scan.
    """
    if user_id is not None:
        return db.execute(
            """
            SELECT st.* FROM scan_stages st
            JOIN scans s ON st.scan_id = s.id
            WHERE st.scan_id = ? AND s.user_id = ?
            ORDER BY st.id ASC
            """,
            (scan_id, user_id),
        ).fetchall()

    return db.execute(
        "SELECT * FROM scan_stages WHERE scan_id = ? ORDER BY id ASC",
        (scan_id,),
    ).fetchall()


# ====================================================================
# SOC THREAT ANALYTICS & REPUTATION ENGINE
# Efficient SQL aggregations for IOC intelligence dashboard
# ====================================================================

def get_ioc_analytics_summary(db, user_id: int, filters: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    """
    Computes aggregated threat intelligence metrics over all user detections using SQL aggregations.
    """
    base_where = "WHERE s.user_id = ?"
    params: list[Any] = [user_id]

    if filters:
        if filters.get("ioc_type"):
            base_where += " AND d.item = ?"
            params.append(filters["ioc_type"])
        if filters.get("severity"):
            base_where += " AND UPPER(d.severity) = ?"
            params.append(filters["severity"].upper())
        if filters.get("doc_type"):
            base_where += " AND s.detected_type = ?"
            params.append(filters["doc_type"])
        if filters.get("days"):
            base_where += " AND s.scanned_at >= DATE('now', '-' || ? || ' days')"
            params.append(filters["days"])
        if filters.get("q"):
            q_str = f"%{filters['q']}%"
            base_where += " AND (d.reason LIKE ? OR d.item LIKE ? OR s.original_filename LIKE ?)"
            params.extend([q_str, q_str, q_str])

    sql = f"""
        SELECT
            COUNT(DISTINCT d.reason) as total_unique_iocs,
            COUNT(DISTINCT CASE WHEN d.item = 'Domain' THEN d.reason END) as unique_domains,
            COUNT(DISTINCT CASE WHEN d.item IN ('External IP', 'IP') THEN d.reason END) as unique_ips,
            COUNT(DISTINCT CASE WHEN d.item IN ('URI', 'URL') THEN d.reason END) as unique_urls,
            COUNT(DISTINCT CASE WHEN d.item IN ('Hash', 'Payload Hash') THEN d.reason END) as unique_hashes,
            COUNT(DISTINCT CASE WHEN d.item IN ('Email', 'Email Address') THEN d.reason END) as unique_emails,
            COUNT(DISTINCT CASE WHEN d.item IN ('FilePath', 'File Path') THEN d.reason END) as unique_file_paths,
            COUNT(DISTINCT d.category) as threat_categories_count,
            COUNT(DISTINCT s.id) as total_scans_analyzed,
            COUNT(DISTINCT CASE WHEN s.risk_level IN ('HIGH', 'CRITICAL') OR s.total_score > 0 THEN s.id END) as malicious_doc_count
        FROM detections d
        JOIN scans s ON d.scan_id = s.id
        {base_where}
    """
    row = db.execute(sql, params).fetchone()
    return dict(row) if row else {
        "total_unique_iocs": 0, "unique_domains": 0, "unique_ips": 0, "unique_urls": 0,
        "unique_hashes": 0, "unique_emails": 0, "unique_file_paths": 0, "threat_categories_count": 0,
        "total_scans_analyzed": 0, "malicious_doc_count": 0,
    }


def get_ioc_frequency_list(db, user_id: int, filters: Optional[dict[str, Any]] = None) -> list[dict[str, Any]]:
    """
    Aggregates distinct IOC values with frequency counts, document count, latest seen, category, severity, reputation.
    """
    base_where = "WHERE s.user_id = ?"
    params: list[Any] = [user_id]

    if filters:
        if filters.get("ioc_type"):
            base_where += " AND d.item = ?"
            params.append(filters["ioc_type"])
        if filters.get("severity"):
            base_where += " AND UPPER(d.severity) = ?"
            params.append(filters["severity"].upper())
        if filters.get("doc_type"):
            base_where += " AND s.detected_type = ?"
            params.append(filters["doc_type"])
        if filters.get("days"):
            base_where += " AND s.scanned_at >= DATE('now', '-' || ? || ' days')"
            params.append(filters["days"])
        if filters.get("q"):
            q_str = f"%{filters['q']}%"
            base_where += " AND (d.reason LIKE ? OR d.item LIKE ? OR s.original_filename LIKE ?)"
            params.extend([q_str, q_str, q_str])

    sql = f"""
        SELECT
            d.reason as ioc_value,
            d.item as ioc_type,
            COUNT(d.id) as occurrence_count,
            COUNT(DISTINCT s.id) as document_count,
            MAX(s.scanned_at) as last_seen,
            MIN(s.scanned_at) as first_seen,
            CASE MAX(
                CASE
                    WHEN UPPER(d.severity) = 'CRITICAL' THEN 5
                    WHEN UPPER(s.risk_level) = 'CRITICAL' AND UPPER(COALESCE(d.severity, '')) != 'INFORMATIONAL' AND d.item IN ('External URL', 'Domain', 'External IP', 'URI', 'IP', 'Payload Hash') THEN 5
                    WHEN UPPER(d.severity) = 'HIGH' THEN 4
                    WHEN UPPER(s.risk_level) = 'HIGH' AND UPPER(COALESCE(d.severity, '')) != 'INFORMATIONAL' AND d.item IN ('External URL', 'Domain', 'External IP', 'URI', 'IP', 'Payload Hash') THEN 4
                    WHEN UPPER(d.severity) = 'MEDIUM' THEN 3
                    WHEN UPPER(s.risk_level) = 'MEDIUM' AND UPPER(COALESCE(d.severity, '')) != 'INFORMATIONAL' AND d.item IN ('External URL', 'Domain', 'External IP', 'URI', 'IP', 'Payload Hash') THEN 3
                    WHEN UPPER(d.severity) = 'LOW' THEN 2
                    ELSE 1
                END
            )
                WHEN 5 THEN 'CRITICAL'
                WHEN 4 THEN 'HIGH'
                WHEN 3 THEN 'MEDIUM'
                WHEN 2 THEN 'LOW'
                ELSE 'INFORMATIONAL'
            END as highest_severity,
            MAX(d.category) as primary_category,
            MAX(CASE 
                WHEN d.action IN ('Removed', 'REMOVED') THEN 'Removed'
                WHEN d.action IN ('Flagged', 'FLAGGED') THEN 'Flagged'
                WHEN d.action IN ('Preserved', 'PRESERVED') THEN 'Preserved'
                WHEN d.action IN ('Observed', 'OBSERVED') THEN 'Observed'
                ELSE d.action 
            END) as decision,
            COALESCE(r.reputation_status, 'UNKNOWN') as reputation_status,
            COALESCE(r.reputation_score, 0) as reputation_score
        FROM detections d
        JOIN scans s ON d.scan_id = s.id
        LEFT JOIN ioc_reputation r ON d.reason = r.ioc_value
        {base_where}
        GROUP BY d.reason, d.item
        ORDER BY occurrence_count DESC, document_count DESC
    """
    rows = db.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


def get_ioc_trends_timeline(db, user_id: int, days: int = 30) -> list[dict[str, Any]]:
    """
    Computes daily timeline breakdown of scan volume, extracted threat indicators, and high-risk scans.
    """
    sql = """
        SELECT
            DATE(s.scanned_at) as scan_date,
            COUNT(DISTINCT s.id) as scan_count,
            COUNT(d.id) as threat_count,
            COUNT(DISTINCT CASE WHEN s.risk_level IN ('HIGH', 'CRITICAL') THEN s.id END) as high_risk_scans
        FROM scans s
        LEFT JOIN detections d ON d.scan_id = s.id
        WHERE s.user_id = ? AND s.scanned_at >= DATE('now', '-' || ? || ' days')
        GROUP BY DATE(s.scanned_at)
        ORDER BY scan_date ASC
    """
    rows = db.execute(sql, (user_id, days)).fetchall()
    return [dict(r) for r in rows]


def get_ioc_detail(db, user_id: int, ioc_value: str) -> Optional[dict[str, Any]]:
    """
    Fetches full SOC relationship detail for a specific IOC indicator across all associated scans.
    """
    rep = db.execute(
        "SELECT * FROM ioc_reputation WHERE ioc_value = ?", (ioc_value,)
    ).fetchone()

    detections = db.execute(
        """
        SELECT
            d.*,
            s.original_filename,
            s.sanitized_filename,
            s.detected_type,
            s.detected_subtype,
            s.scanned_at,
            s.risk_level,
            s.total_score
        FROM detections d
        JOIN scans s ON d.scan_id = s.id
        WHERE d.reason = ? AND s.user_id = ?
        ORDER BY s.scanned_at DESC
        """,
        (ioc_value, user_id),
    ).fetchall()

    if not detections:
        return None

    det_list = [dict(r) for r in detections]
    scan_ids = list({d["scan_id"] for d in det_list})

    # Co-occurring IOCs in the same scan sessions
    co_occurring = []
    if scan_ids:
        placeholders = ",".join("?" * len(scan_ids))
        co_rows = db.execute(
            f"""
            SELECT
                d.reason as ioc_value,
                d.item as ioc_type,
                COUNT(DISTINCT d.scan_id) as co_occurrence_count
            FROM detections d
            WHERE d.scan_id IN ({placeholders}) AND d.reason != ?
            GROUP BY d.reason, d.item
            ORDER BY co_occurrence_count DESC
            LIMIT 15
            """,
            (*scan_ids, ioc_value),
        ).fetchall()
        co_occurring = [dict(c) for c in co_rows]

    first_det = det_list[0]
    return {
        "ioc_value": ioc_value,
        "ioc_type": first_det["item"],
        "category": first_det["category"],
        "severity": first_det["severity"],
        "reputation_status": rep["reputation_status"] if rep else "UNKNOWN",
        "reputation_score": rep["reputation_score"] if rep else 0,
        "last_checked_at": rep["last_checked_at"] if rep else None,
        "occurrence_count": len(det_list),
        "document_count": len(scan_ids),
        "detections": det_list,
        "co_occurring_iocs": co_occurring,
    }


def update_ioc_reputation(
    db, ioc_value: str, ioc_type: str, status: str, score: int = 0, notes: Optional[str] = None
) -> None:
    """
    Inserts or updates the reputation record for an indicator.
    """
    db.execute(
        """
        INSERT INTO ioc_reputation (ioc_value, ioc_type, reputation_status, reputation_score, last_checked_at, notes_json)
        VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP, ?)
        ON CONFLICT(ioc_value) DO UPDATE SET
            reputation_status = excluded.reputation_status,
            reputation_score = excluded.reputation_score,
            last_checked_at = CURRENT_TIMESTAMP,
            notes_json = excluded.notes_json
        """,
        (ioc_value, ioc_type, status, score, notes),
    )
    db.commit()

