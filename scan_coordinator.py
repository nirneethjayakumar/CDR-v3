"""
ScanCoordinator — application-layer orchestration between Flask and sanitizers.

This module sits strictly BETWEEN the presentation layer (Flask) and the
sanitization layer (sanitizer.py). It owns workflow sequencing only:

    verify → classify → deduplicate → dispatch → persist → result

Supports user-isolated scanning and workspace tracking.
"""

from __future__ import annotations

import logging
import os
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

from db import get_db, record_scan_signature
from signer import signer
from workspace import get_user_sanitized_dir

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
    sanitize_ppt_ooxml_with_report,
)


logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Result models
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DetectionRecord:
    """Immutable snapshot of one row in the detections table."""
    item: str
    location: str
    reason: str
    score: int
    action: str


@dataclass
class ScanResult:
    """Outcome envelope returned to the presentation layer after one scan attempt."""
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
    Application service that coordinates a single uploaded-file scan for a specific user.
    """

    def scan(
        self,
        input_path: str,
        expected_category: str,
        user_id: int = 1,
        original_filename: str | None = None,
    ) -> ScanResult:
        """
        Run the full scan workflow for one on-disk upload belonging to user_id.
        """
        input_path = str(input_path)
        orig_name = original_filename or Path(input_path).name

        # Step 1 — confirm the upload landed on disk before any further work.
        if not self._file_exists(input_path):
            message = f"Upload path does not exist: {input_path}"
            logger.warning(message)
            return ScanResult(success=False, input_path=input_path, error_message=message)

        # Step 2 — magic-byte classification.
        detected = detect_file_type(input_path)
        detected_category = detected["category"]
        detected_subtype = detected["subtype"]

        logger.info(
            "Classified upload path=%s user_id=%s category=%s subtype=%s",
            input_path,
            user_id,
            detected_category,
            detected_subtype,
        )

        # Step 3 — route/category guard; discard spoofed uploads immediately.
        if detected_category != expected_category:
            message = (
                f"Category mismatch for '{orig_name}': "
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

        # Step 5 — skip re-processing when this exact payload was scanned before BY THIS USER.
        duplicate = self._find_existing_scan(sha256, user_id=user_id)
        if duplicate is not None:
            logger.info(
                "Duplicate upload sha256=%s user_id=%s — returning existing scan id=%s",
                sha256,
                user_id,
                duplicate["id"],
            )
            return self._build_result_from_scan_row(duplicate)

        # Steps 6–10 — category-specific dispatch and persistence.
        if expected_category == "PDF":
            return self._scan_pdf(input_path, sha256, detected, user_id=user_id, original_filename=orig_name)
        if expected_category == "OOXML":
            return self._scan_ooxml(input_path, sha256, detected, user_id=user_id, original_filename=orig_name)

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
        user_id: int = 1,
        original_filename: str | None = None,
    ) -> ScanResult:
        """PDF workflow."""
        try:
            output_path = sanitize_pdf(
                input_pdf=input_path,
                user_id=user_id,
                original_filename=original_filename,
            )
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

        if output_path is None:
            existing = self._find_existing_scan(sha256, user_id=user_id)
            if existing is not None:
                return self._build_result_from_scan_row(existing)
            message = (
                f"PDF sanitizer returned no output for '{input_path}' "
                f"and no existing scan was found for user_id={user_id} sha256={sha256}."
            )
            logger.error(message)
            return ScanResult(
                success=False,
                input_path=input_path,
                sha256=sha256,
                file_category=detected["category"],
                error_message=message,
            )

        scan_row = self._find_existing_scan(sha256, user_id=user_id)
        if scan_row is None:
            message = (
                f"PDF sanitization succeeded but no scan record exists "
                f"for sha256={sha256} user_id={user_id}."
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

        try:
            db = get_db()
            out_sha256 = compute_sha256(output_path)
            sig_res = signer.sign_hash(out_sha256)
            record_scan_signature(
                db,
                scan_id=scan_row["id"],
                sha256=out_sha256,
                signature_b64=sig_res["signature_b64"],
                algorithm=sig_res["algorithm"],
                key_id=sig_res["key_id"],
                status=sig_res["status"],
                signed_at=sig_res.get("signed_at"),
            )
            db.commit()
        except Exception as exc:
            logger.warning("Failed to record signature for PDF scan_id=%s: %s", scan_row["id"], exc)
        finally:
            db.close()

        logger.info(
            "PDF scan completed scan_id=%s user_id=%s output_path=%s",
            scan_row["id"],
            user_id,
            output_path,
        )
        return self._build_result_from_scan_row(scan_row, output_path=output_path)


    def _scan_ooxml(
        self,
        input_path: str,
        sha256: str,
        detected: dict,
        user_id: int = 1,
        original_filename: str | None = None,
    ) -> ScanResult:
        """OOXML workflow."""
        orig_name = original_filename or Path(input_path).name
        sanitized_dir = get_user_sanitized_dir(user_id)
        output_path = str(sanitized_dir / f"{uuid.uuid4()}_{Path(orig_name).stem}_SANITIZED{Path(orig_name).suffix}")

        try:
            ooxml_report = sanitize_ppt_ooxml_with_report(input_path=input_path, output_path=output_path, user_id=user_id)
            output_path = ooxml_report.output_path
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
            message = f"OOXML sanitizer did not produce an output file for '{input_path}'."
            logger.error(message)
            return ScanResult(
                success=False,
                input_path=input_path,
                sha256=sha256,
                file_category=detected["category"],
                error_message=message,
            )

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
                ooxml_report=ooxml_report,
                user_id=user_id,
                original_filename=orig_name,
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
            "OOXML scan completed scan_id=%s user_id=%s output_path=%s risk_level=%s",
            scan_id,
            user_id,
            output_path,
            risk_level,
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
        ooxml_report=None,
        user_id: int = 1,
        original_filename: str | None = None,
    ) -> tuple[int, int, str]:
        """Insert scan + detection rows for an OOXML upload."""
        input_file = Path(input_path)
        output_file = Path(output_path)
        orig_name = original_filename or input_file.name

        cursor = db.execute(
            """
            INSERT INTO scans
            (user_id, original_filename, sanitized_filename, input_path,
             output_path, total_score, sha256, risk_level,
             detected_type, detected_subtype)
            VALUES (?, ?, ?, ?, ?, 0, ?, 'PENDING', ?, ?)
            """,
            (
                user_id,
                orig_name,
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

        score_by_severity = {
            "CRITICAL": 90,
            "HIGH": 70,
            "MEDIUM": 40,
            "LOW": 20,
            "INFO": 10,
        }
        recorded_matches = set()

        if ooxml_report and hasattr(ooxml_report, "plan") and ooxml_report.plan:
            for op in ooxml_report.plan.operations:
                op_name = op.operation.name if hasattr(op.operation, "name") else str(op.operation)
                if op_name in ("REMOVE_NODE", "REMOVE_EDGE"):
                    action_taken = "REMOVED"
                elif op_name == "DISCONNECT_RELATIONSHIP":
                    action_taken = "DISARMED"
                elif op_name == "REWRITE_METADATA":
                    action_taken = "REWRITTEN"
                else:
                    action_taken = "REMOVED"

                for match in op.threat_matches:
                    key = (match.definition.id, op.target_node)
                    if key in recorded_matches:
                        continue
                    recorded_matches.add(key)

                    category_val = (
                        match.definition.category.value
                        if hasattr(match.definition.category, "value")
                        else str(match.definition.category)
                    )
                    severity_val = (
                        match.definition.severity.value
                        if hasattr(match.definition.severity, "value")
                        else str(match.definition.severity)
                    ).upper()

                    score_val = score_by_severity.get(severity_val, 30)

                    item_name = match.definition.name
                    cat_lower = category_val.lower()
                    def_id = match.definition.id
                    if cat_lower == "macro":
                        item_name = "VBA Macro"
                    elif cat_lower == "activex":
                        item_name = "ActiveX Control"
                    elif cat_lower == "embedded_object":
                        item_name = "OLE Object"
                    elif cat_lower == "embedded_package":
                        item_name = "Embedded Package"
                    elif cat_lower == "external_reference":
                        if "hyperlink" in def_id.lower() or "hyperlink" in match.definition.name.lower():
                            item_name = "External Hyperlink"
                        else:
                            item_name = "External Relationship"
                    elif cat_lower == "dde":
                        item_name = "DDE Command"
                    elif cat_lower == "security_metadata":
                        item_name = "Digital Signature"

                    explanation = match.explanation or match.definition.description or op.explanation

                    db.execute(
                        """
                        INSERT INTO detections
                        (scan_id, item, location, reason, score, action, group_id, category, severity, threat_id)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            scan_id,
                            item_name,
                            op.target_node,
                            explanation,
                            score_val,
                            action_taken,
                            report.group_id,
                            category_val,
                            severity_val,
                            def_id,
                        ),
                    )
                    report.total_score += score_val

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

        try:
            out_sha256 = compute_sha256(output_path)
            sig_res = signer.sign_hash(out_sha256)
            record_scan_signature(
                db,
                scan_id=scan_id,
                sha256=out_sha256,
                signature_b64=sig_res["signature_b64"],
                algorithm=sig_res["algorithm"],
                key_id=sig_res["key_id"],
                status=sig_res["status"],
                signed_at=sig_res.get("signed_at"),
            )
        except Exception as exc:
            logger.warning("Failed to record signature for OOXML scan_id=%s: %s", scan_id, exc)

        return scan_id, report.total_score, final_risk



    # ------------------------------------------------------------------
    # Database read helpers
    # ------------------------------------------------------------------

    def _find_existing_scan(self, sha256: str, user_id: int = 1):
        """Return the scans row for *sha256* owned by user_id, or None."""
        db = get_db()
        try:
            return db.execute(
                "SELECT * FROM scans WHERE sha256=? AND user_id=? ORDER BY id DESC LIMIT 1",
                (sha256, user_id),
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
        """Construct a success ScanResult from an existing scans table row."""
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
        return os.path.isfile(path)

    @staticmethod
    def _delete_uploaded_file(path: str) -> None:
        try:
            os.remove(path)
            logger.info("Discarded rejected upload path=%s", path)
        except OSError as exc:
            logger.warning("Could not delete rejected upload path=%s: %s", path, exc)

    @staticmethod
    def _delete_output_file(path: str) -> None:
        try:
            os.remove(path)
            logger.info("Removed orphaned sanitized output path=%s", path)
        except OSError as exc:
            logger.warning("Could not remove orphaned sanitized output path=%s: %s", path, exc)
