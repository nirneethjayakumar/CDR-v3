"""
ScanCoordinator — application-layer orchestration between Flask and sanitizers.

This module sits strictly BETWEEN the presentation layer (Flask) and the
sanitization layer (sanitizer.py).  It owns workflow sequencing only:

    verify → classify → deduplicate → dispatch → persist → result

It must never parse OOXML, touch the PackageGraph, or invoke Engine/Builder/Writer
directly.  All file transformation is delegated to the existing sanitizers.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

from db import get_db
from sanitizer import (
    CDRReport,
    compute_sha256,
    defang_url,
    detect_file_type,
    extract_domains,
    extract_iocs_from_bytes,
    risk,
    sanitize_pdf,
    sanitize_ppt_ooxml,
)

# ---------------------------------------------------------------------------
# Module logger — replaces ad-hoc print() calls from Flask upload handlers.
# Flask remains responsible for HTTP; the coordinator emits structured logs only.
# ---------------------------------------------------------------------------
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Result models
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DetectionRecord:
    """
    Immutable snapshot of one row in the detections table.

    Kept separate from ScanResult so Flask (or tests) can render audit trails
    without issuing another database round-trip.
    """

    item: str
    location: str
    reason: str
    score: int
    action: str


@dataclass
class ScanResult:
    """
    Outcome envelope returned to the presentation layer after one scan attempt.

    Flask uses this to decide redirects, flash messages, or per-file status —
    the coordinator itself never constructs HTTP responses.
    """

    success: bool
    scan_id: int | None = None
    input_path: str = ""
    output_path: str | None = None
    sha256: str | None = None
    file_category: str | None = None
    risk_level: str | None = None
    detections: Sequence[DetectionRecord] = field(default_factory=tuple)
    error_message: str | None = None


# ---------------------------------------------------------------------------
# Coordinator
# ---------------------------------------------------------------------------

class ScanCoordinator:
    """
    Application service that coordinates a single uploaded-file scan.

    Responsibility: workflow orchestration only — no sanitization, no HTTP,
    no OOXML engine internals.
    """

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def scan(self, input_path: str, expected_category: str) -> ScanResult:
        """
        Run the full scan workflow for one on-disk upload.

        Parameters
        ----------
        input_path:
            Absolute or relative path to a file that Flask has already saved.
        expected_category:
            Route-declared category guard — ``"PDF"`` or ``"OOXML"``.
            Must match ``detect_file_type()["category"]`` or the upload is rejected.

        Returns
        -------
        ScanResult
            Always returned; never raises for expected validation failures.
        """
        input_path = str(input_path)

        # Step 1 — confirm the upload landed on disk before any further work.
        if not self._file_exists(input_path):
            message = f"Upload path does not exist: {input_path}"
            logger.warning(message)
            return ScanResult(success=False, input_path=input_path, error_message=message)

        # Step 2 — magic-byte classification (delegated, never reimplemented).
        detected = detect_file_type(input_path)
        detected_category = detected["category"]
        detected_subtype = detected["subtype"]

        logger.info(
            "Classified upload path=%s category=%s subtype=%s",
            input_path,
            detected_category,
            detected_subtype,
        )

        # Step 3 — route/category guard; discard spoofed uploads immediately.
        if detected_category != expected_category:
            message = (
                f"Category mismatch for '{Path(input_path).name}': "
                f"route expected '{expected_category}', "
                f"detect_file_type() reported '{detected_category}' "
                f"(subtype={detected_subtype!r}). Upload discarded."
            )
            logger.warning(message)
            self._delete_uploaded_file(input_path)
            return ScanResult(
                success=False,
                input_path=input_path,
                file_category=detected_category,
                error_message=message,
            )

        # Step 4 — content hash for deduplication and forensic correlation.
        try:
            sha256 = compute_sha256(input_path)
        except OSError as exc:
            message = f"Unable to hash upload '{input_path}': {exc}"
            logger.exception(message)
            return ScanResult(success=False, input_path=input_path, error_message=message)

        # Step 5 — skip re-processing when this exact payload was scanned before.
        # Uses the same sha256 column and scans table that sanitize_pdf() queries.
        duplicate = self._find_existing_scan(sha256)
        if duplicate is not None:
            logger.info(
                "Duplicate upload sha256=%s — returning existing scan id=%s",
                sha256,
                duplicate["id"],
            )
            return self._build_result_from_scan_row(duplicate)

        # Steps 6–10 — category-specific dispatch and persistence.
        if expected_category == "PDF":
            return self._scan_pdf(input_path, sha256, detected)
        if expected_category == "OOXML":
            return self._scan_ooxml(input_path, sha256, detected)

        # Defensive branch: callers should only pass supported categories.
        message = f"Unsupported expected_category: {expected_category!r}"
        logger.error(message)
        return ScanResult(
            success=False,
            input_path=input_path,
            sha256=sha256,
            file_category=detected_category,
            error_message=message,
        )

    # ------------------------------------------------------------------
    # Category workflows
    # ------------------------------------------------------------------

    def _scan_pdf(
        self,
        input_path: str,
        sha256: str,
        detected: dict,
    ) -> ScanResult:
        """
        PDF workflow.

        ``sanitize_pdf()`` is treated as an opaque, completed sanitizer: it
        already inserts the scan row, records detections via ``CDRReport``,
        computes risk, and commits.  The coordinator performs step 6 and then
        reads back the persisted state — it does not duplicate steps 7–10.
        """
        try:
            output_path = sanitize_pdf(input_path)
        except Exception as exc:
            message = f"PDF sanitization failed for '{input_path}': {exc}"
            logger.exception(message)
            return ScanResult(
                success=False,
                input_path=input_path,
                sha256=sha256,
                file_category=detected["category"],
                error_message=message,
            )

        # sanitize_pdf returns None when it detects a duplicate internally
        # (e.g. race between two concurrent uploads of the same file).
        if output_path is None:
            existing = self._find_existing_scan(sha256)
            if existing is not None:
                return self._build_result_from_scan_row(existing)
            message = (
                f"PDF sanitizer returned no output for '{input_path}' "
                f"and no existing scan was found for sha256={sha256}."
            )
            logger.error(message)
            return ScanResult(
                success=False,
                input_path=input_path,
                sha256=sha256,
                file_category=detected["category"],
                error_message=message,
            )

        scan_row = self._find_existing_scan(sha256)
        if scan_row is None:
            message = (
                f"PDF sanitization succeeded but no scan record exists "
                f"for sha256={sha256}."
            )
            logger.error(message)
            return ScanResult(
                success=False,
                input_path=input_path,
                output_path=output_path,
                sha256=sha256,
                file_category=detected["category"],
                error_message=message,
            )

        logger.info(
            "PDF scan completed scan_id=%s output_path=%s",
            scan_row["id"],
            output_path,
        )
        return self._build_result_from_scan_row(scan_row, output_path=output_path)

    def _scan_ooxml(
        self,
        input_path: str,
        sha256: str,
        detected: dict,
    ) -> ScanResult:
        """
        OOXML workflow.

        ``sanitize_ppt_ooxml()`` performs file transformation only (Engine →
        Writer).  Persistence steps 7–10 live here in the coordinator so the
        dashboard, IOC views, and download routes receive the same audit trail
        shape that PDF scans already produce.
        """
        # Step 6 — delegate sanitization; no DB work yet so failures stay clean.
        try:
            output_path = sanitize_ppt_ooxml(input_path)
        except Exception as exc:
            message = f"OOXML sanitization failed for '{input_path}': {exc}"
            logger.exception(message)
            return ScanResult(
                success=False,
                input_path=input_path,
                sha256=sha256,
                file_category=detected["category"],
                error_message=message,
            )

        if not output_path or not os.path.isfile(output_path):
            message = (
                f"OOXML sanitizer did not produce an output file for '{input_path}'."
            )
            logger.error(message)
            return ScanResult(
                success=False,
                input_path=input_path,
                sha256=sha256,
                file_category=detected["category"],
                error_message=message,
            )

        # Steps 7–10 — persist using the same schema and helpers as PDF scans.
        db = get_db()
        scan_id = None
        total_score = 0
        risk_level = "PENDING"
        try:
            scan_id, total_score, risk_level = self._persist_ooxml_scan(
                db=db,
                input_path=input_path,
                output_path=output_path,
                sha256=sha256,
                detected=detected,
            )
            db.commit()
        except Exception as exc:
            db.rollback()
            self._delete_output_file(output_path)
            message = f"Failed to persist OOXML scan for '{input_path}': {exc}"
            logger.exception(message)
            return ScanResult(
                success=False,
                input_path=input_path,
                output_path=output_path,
                sha256=sha256,
                file_category=detected["category"],
                error_message=message,
            )
        finally:
            db.close()

        scan_row = self._find_scan_by_id(scan_id)
        if scan_row is None:
            message = f"OOXML scan committed but scan id={scan_id} is not readable."
            logger.error(message)
            return ScanResult(
                success=False,
                input_path=input_path,
                output_path=output_path,
                sha256=sha256,
                file_category=detected["category"],
                error_message=message,
            )

        logger.info(
            "OOXML scan completed scan_id=%s output_path=%s risk_level=%s total_score=%s",
            scan_id,
            output_path,
            risk_level,
            total_score,
        )
        return self._build_result_from_scan_row(scan_row, output_path=output_path)

    # ------------------------------------------------------------------
    # Persistence helpers (OOXML path)
    # ------------------------------------------------------------------

    def _persist_ooxml_scan(
        self,
        db,
        input_path: str,
        output_path: str,
        sha256: str,
        detected: dict,
    ) -> tuple[int, int, str]:
        """
        Insert scan + detection rows for an OOXML upload.

        Mirrors the ``sanitize_pdf()`` persistence contract:
          • INSERT scans (risk_level='PENDING' initially)
          • CDRReport.found → INSERT detections
          • UPDATE scans with final score and risk
          • caller commits

        IOC extraction reuses the same byte-level helpers PDF scans use;
        structural threat removals remain inside OOXMLCDREngine and are not
        re-reported here (the coordinator never inspects package internals).
        """
        input_file = Path(input_path)
        output_file = Path(output_path)

        # Column list matches sanitize_pdf() INSERT exactly (db.py scans schema).
        cursor = db.execute(
            """
            INSERT INTO scans
            (original_filename, sanitized_filename, input_path,
             output_path, total_score, sha256, risk_level,
             detected_type, detected_subtype)
            VALUES (?, ?, ?, ?, 0, ?, 'PENDING', ?, ?)
            """,
            (
                input_file.name,
                output_file.name,
                input_path,
                output_path,
                sha256,
                detected["category"],
                detected["subtype"],
            ),
        )
        scan_id = cursor.lastrowid
        report = CDRReport(scan_id, db)

        # Reuse existing IOC detection logic — byte scan only, no OOXML parsing.
        raw_bytes = input_file.read_bytes()
        urls, ips = extract_iocs_from_bytes(raw_bytes)
        domains = extract_domains(urls)

        for url in urls:
            report.found("External URL", "OOXML Binary", defang_url(url))

        for ip in ips:
            report.found("External IP", "OOXML Binary", ip)

        for domain in domains:
            report.found("Domain", "OOXML Binary", domain)

        final_risk = risk(report.total_score)

        db.execute(
            """
            UPDATE scans
            SET total_score=?, risk_level=?
            WHERE id=?
            """,
            (report.total_score, final_risk, scan_id),
        )

        return scan_id, report.total_score, final_risk

    # ------------------------------------------------------------------
    # Database read helpers
    # ------------------------------------------------------------------

    def _find_existing_scan(self, sha256: str):
        """Return the scans row for *sha256*, or None if this payload is new."""
        db = get_db()
        try:
            return db.execute(
                "SELECT * FROM scans WHERE sha256=? ORDER BY id DESC LIMIT 1",
                (sha256,),
            ).fetchone()
        finally:
            db.close()

    def _find_scan_by_id(self, scan_id: int):
        """Fetch a single scan row by primary key."""
        db = get_db()
        try:
            return db.execute(
                "SELECT * FROM scans WHERE id=?",
                (scan_id,),
            ).fetchone()
        finally:
            db.close()

    def _fetch_detections(self, scan_id: int) -> tuple[DetectionRecord, ...]:
        """Load all detection evidence rows for a completed scan."""
        db = get_db()
        try:
            rows = db.execute(
                """
                SELECT item, location, reason, score, action
                FROM detections
                WHERE scan_id=?
                ORDER BY id
                """,
                (scan_id,),
            ).fetchall()
        finally:
            db.close()

        return tuple(
            DetectionRecord(
                item=row["item"],
                location=row["location"],
                reason=row["reason"],
                score=row["score"],
                action=row["action"],
            )
            for row in rows
        )

    def _build_result_from_scan_row(
        self,
        scan_row,
        output_path: str | None = None,
    ) -> ScanResult:
        """
        Construct a success ScanResult from an existing scans table row.

        Shared by duplicate short-circuit, PDF post-sanitize read-back, and
        OOXML post-commit verification so Flask always receives a uniform shape.
        """
        resolved_output = output_path or scan_row["output_path"]
        detections = self._fetch_detections(scan_row["id"])

        return ScanResult(
            success=True,
            scan_id=scan_row["id"],
            input_path=scan_row["input_path"],
            output_path=resolved_output,
            sha256=scan_row["sha256"],
            file_category=scan_row["detected_type"],
            risk_level=scan_row["risk_level"],
            detections=detections,
        )

    # ------------------------------------------------------------------
    # Filesystem helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _file_exists(path: str) -> bool:
        """Step 1 guard — cheap existence check before any I/O-heavy work."""
        return os.path.isfile(path)

    @staticmethod
    def _delete_uploaded_file(path: str) -> None:
        """
        Remove a rejected upload after category mismatch (step 3).

        Failures are logged but not propagated; a orphaned upload is less harmful
        than crashing the coordinator and leaving Flask without a ScanResult.
        """
        try:
            os.remove(path)
            logger.info("Discarded rejected upload path=%s", path)
        except OSError as exc:
            logger.warning("Could not delete rejected upload path=%s: %s", path, exc)

    @staticmethod
    def _delete_output_file(path: str) -> None:
        """
        Best-effort cleanup when DB persistence fails after sanitization.

        Prevents orphaned sanitized files that have no corresponding scan row.
        """
        try:
            os.remove(path)
            logger.info("Removed orphaned sanitized output path=%s", path)
        except OSError as exc:
            logger.warning("Could not remove orphaned sanitized output path=%s: %s", path, exc)
