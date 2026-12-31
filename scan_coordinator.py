"""
ScanCoordinator — application-layer orchestration between Flask and sanitizers.

This module owns workflow sequencing, state persistence, stage timing, structured
audit logging, and fail-safe lifecycle guarantees:

    VERIFICATION → CLASSIFICATION → CATEGORY_GUARD → HASHING_DEDUPLICATION → SANITIZATION → SIGNING_VERIFICATION
"""

from __future__ import annotations

import logging
import os
import time
import traceback
import uuid
from datetime import datetime, timezone
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

from queue_manager import QueueManager, TaskPayload, ResultPayload
from db import (
    create_initial_scan,
    get_db,
    record_scan_signature,
    record_stage_end,
    record_stage_start,
    update_scan_lifecycle,
)
from security import verify_safe_path
from signer import signer
from structured_logger import log_audit_event
from workspace import get_base_dir, get_user_sanitized_dir

from sanitizer import (
    CDRReport,
    compute_sha256,
    defang_url,
    detect_file_type,
    extract_domains,
    extract_iocs_from_bytes,
    risk,
    sanitize_pdf_with_report,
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
    is_quarantined: bool = False


# ---------------------------------------------------------------------------
# Coordinator
# ---------------------------------------------------------------------------

class ScanCoordinator:
    """
    Application service coordinating document scan lifecycles, structured logging,
    security verification, stage metrics, and audit persistence.
    """

    def __init__(self, queue_manager: QueueManager | None = None) -> None:
        self.queue_manager = queue_manager or QueueManager()

    def scan(
        self,
        input_path: str,
        expected_category: str,
        user_id: int = 1,
        original_filename: str | None = None,
        ip_address: str | None = None,
        use_queue: bool = False,
    ) -> ScanResult:
        """
        Run the full persistent scan lifecycle for an upload belonging to user_id.
        Guarantees that a scan record is created immediately and updated safely,
        even if an unexpected exception occurs.
        """
        scan_start_time = time.perf_counter()
        input_path = str(input_path)
        orig_name = original_filename or Path(input_path).name

        db = get_db()
        scan_id: int | None = None

        # Stage 0: Instant persistent scan creation (CREATED state)
        try:
            scan_id = create_initial_scan(
                db=db,
                user_id=user_id,
                original_filename=orig_name,
                input_path=input_path,
            )
            db.commit()

            log_audit_event(
                stage="INITIALIZATION",
                operation="CREATE_SCAN_RECORD",
                scan_id=scan_id,
                user_id=user_id,
                severity="INFO",
                status="SUCCESS",
                metadata={"original_filename": orig_name, "input_path": input_path, "expected_category": expected_category},
                ip_address=ip_address,
                db=db,
            )
        except Exception as exc:
            db.rollback()
            db.close()
            message = f"Failed to initialize scan record for '{orig_name}': {exc}"
            logger.exception(message)
            return ScanResult(success=False, input_path=input_path, error_message=message)

        try:
            # Stage 1: Verification & Path Security Guard
            st_id = record_stage_start(db, scan_id, "VERIFICATION")
            db.commit()
            t0 = time.perf_counter()

            if not self._file_exists(input_path):
                msg = f"Upload path does not exist: {input_path}"
                dur = int((time.perf_counter() - t0) * 1000)
                record_stage_end(db, st_id, status="FAILED", error_message=msg, duration_ms=dur)
                update_scan_lifecycle(db, scan_id, status="FAILED", current_stage="VERIFICATION", error_message=msg, duration_ms=dur)
                db.commit()
                log_audit_event("VERIFICATION", "FILE_EXISTS_CHECK", scan_id=scan_id, user_id=user_id, execution_time_ms=dur, severity="ERROR", status="FAILED", exception_details=msg, ip_address=ip_address, db=db)
                return ScanResult(success=False, scan_id=scan_id, input_path=input_path, error_message=msg)

            try:
                import tempfile
                allowed_roots = [get_base_dir(), Path(tempfile.gettempdir())]
                is_safe = False
                for root in allowed_roots:
                    try:
                        verify_safe_path(input_path, root)
                        is_safe = True
                        break
                    except ValueError:
                        pass
                if not is_safe:
                    raise ValueError(f"Path traversal detected: '{input_path}' resolves outside allowed workspace or system temp directories.")

                # File size check
                from security import validate_file_size, inspect_zip_archive, ZipSecurityError
                valid_sz, actual_sz = validate_file_size(input_path)
                if not valid_sz:
                    raise ValueError(f"File size limit exceeded or empty file: {actual_sz} bytes")

                # We defer Zip bomb and container integrity checks to Stage 3,
                # AFTER we confirm the file's true identity via Magic Bytes.

            except (ValueError, ZipSecurityError) as val_err:
                msg = str(val_err)
                dur = int((time.perf_counter() - t0) * 1000)
                record_stage_end(db, st_id, status="FAILED", error_message=msg, duration_ms=dur)
                update_scan_lifecycle(db, scan_id, status="FAILED", current_stage="VERIFICATION", error_message=msg, duration_ms=dur)
                db.commit()
                log_audit_event("VERIFICATION", "PATH_SECURITY_CHECK", scan_id=scan_id, user_id=user_id, execution_time_ms=dur, severity="CRITICAL", status="FAILED", exception_details=msg, ip_address=ip_address, db=db)
                self._delete_uploaded_file(input_path)
                return ScanResult(success=False, scan_id=scan_id, input_path=input_path, error_message=msg)

            dur_ver = int((time.perf_counter() - t0) * 1000)
            record_stage_end(db, st_id, status="COMPLETED", duration_ms=dur_ver)
            db.commit()
            log_audit_event("VERIFICATION", "VERIFICATION_COMPLETE", scan_id=scan_id, user_id=user_id, execution_time_ms=dur_ver, status="SUCCESS", ip_address=ip_address, db=db)

            # Stage 2: Magic-Byte Classification
            st_id = record_stage_start(db, scan_id, "CLASSIFICATION")
            db.commit()
            t0 = time.perf_counter()

            detected = detect_file_type(input_path)
            detected_category = detected["category"]
            dur_class = int((time.perf_counter() - t0) * 1000)
            record_stage_end(db, st_id, status="COMPLETED", duration_ms=dur_class)
            db.commit()
            log_audit_event("CLASSIFICATION", "MAGIC_BYTE_CLASSIFIED", scan_id=scan_id, user_id=user_id, execution_time_ms=dur_class, status="SUCCESS", metadata={"detected_category": detected_category, "detected_subtype": detected.get("subtype")}, ip_address=ip_address, db=db)

            # Stage 3: Type Validation
            st_id = record_stage_start(db, scan_id, "TYPE_VALIDATION")
            db.commit()
            t0 = time.perf_counter()

            if expected_category and detected_category != expected_category:
                msg = f"File content '{detected_category}' does not match expected category '{expected_category}'"
                dur = int((time.perf_counter() - t0) * 1000)
                record_stage_end(db, st_id, status="FAILED", error_message=msg, duration_ms=dur)
                update_scan_lifecycle(db, scan_id, status="FAILED", current_stage="TYPE_VALIDATION", error_message=msg, duration_ms=dur)
                db.commit()
                log_audit_event("TYPE_VALIDATION", "TYPE_MISMATCH", scan_id=scan_id, user_id=user_id, execution_time_ms=dur, severity="CRITICAL", status="FAILED", exception_details=msg, metadata={"expected": expected_category, "detected": detected_category}, ip_address=ip_address, db=db)
                self._delete_uploaded_file(input_path)
                return ScanResult(success=False, scan_id=scan_id, input_path=input_path, file_category=detected_category, error_message=msg)

            dur_tv = int((time.perf_counter() - t0) * 1000)
            record_stage_end(db, st_id, status="COMPLETED", duration_ms=dur_tv)
            db.commit()
            log_audit_event("TYPE_VALIDATION", "TYPE_VALIDATION_PASSED", scan_id=scan_id, user_id=user_id, execution_time_ms=dur_tv, status="SUCCESS", ip_address=ip_address, db=db)

            # Initialize hash before container integrity check so quarantine records never hit UnboundLocalError
            sha256 = ""
            try:
                sha256 = compute_sha256(input_path)
            except OSError:
                pass

            # Stage 3.5: Container Integrity Guard (formerly in Stage 1)
            st_id = record_stage_start(db, scan_id, "CONTAINER_INTEGRITY")
            db.commit()
            t0 = time.perf_counter()
            
            try:
                if detected_category == "OOXML":
                    from security import inspect_zip_archive
                    inspect_zip_archive(input_path)
            except Exception as container_err:
                msg = str(container_err)
                dur = int((time.perf_counter() - t0) * 1000)
                record_stage_end(db, st_id, status="COMPLETED", error_message=msg, duration_ms=dur)
                res = self._handle_quarantined_threat(
                    db=db,
                    scan_id=scan_id,
                    input_path=input_path,
                    sha256=sha256 or "",
                    detected={"category": detected_category},
                    user_id=user_id,
                    original_filename=orig_name,
                    error_msg=msg,
                    ip_address=ip_address,
                )
                self._delete_uploaded_file(input_path)
                return res

            dur_ci = int((time.perf_counter() - t0) * 1000)
            record_stage_end(db, st_id, status="COMPLETED", duration_ms=dur_ci)
            db.commit()


            # Stage 4: Deduplication & Hash Lookup
            st_id = record_stage_start(db, scan_id, "HASH_DEDUPLICATION")
            db.commit()
            t0 = time.perf_counter()

            sha256 = compute_sha256(input_path)
            detected_subtype = detected.get("subtype")

            duplicate = self._find_existing_completed_scan(db, sha256, user_id=user_id)
            if duplicate is not None and duplicate["id"] != scan_id:
                dur_dedup = int((time.perf_counter() - t0) * 1000)
                record_stage_end(db, st_id, status="COMPLETED", metadata={"duplicate_scan_id": duplicate["id"]}, duration_ms=dur_dedup)

                # Link current scan_id to duplicate result
                out_path = duplicate["output_path"]
                
                # Copy threat detection evidence to new scan so UI renders correctly
                db.execute(
                    "INSERT INTO detections (scan_id, item, location, reason, score, action, group_id, category, severity, threat_id) SELECT ?, item, location, reason, score, action, group_id, category, severity, threat_id FROM detections WHERE scan_id = ?",
                    (scan_id, duplicate["id"])
                )
                
                update_scan_lifecycle(
                    db,
                    scan_id=scan_id,
                    status="COMPLETED",
                    current_stage="COMPLETED",
                    total_score=duplicate["total_score"],
                    risk_level=duplicate["risk_level"],
                    output_path=out_path,
                    sanitized_filename=duplicate["sanitized_filename"],
                    sha256=sha256,
                    detected_type=detected_category,
                    detected_subtype=detected_subtype,
                    duration_ms=int((time.perf_counter() - scan_start_time) * 1000),
                )
                db.commit()
                log_audit_event("HASH_DEDUPLICATION", "DEDUPLICATION_MATCH", scan_id=scan_id, user_id=user_id, execution_time_ms=dur_dedup, status="SUCCESS", metadata={"duplicate_scan_id": duplicate["id"]}, ip_address=ip_address, db=db)

                return self._build_result_from_scan_row(db, scan_row=duplicate, active_scan_id=scan_id)

            dur_hash = int((time.perf_counter() - t0) * 1000)
            record_stage_end(db, st_id, status="COMPLETED", duration_ms=dur_hash)
            db.commit()

            # Optional Asynchronous Queue Dispatch (RabbitMQ Worker Subsystem)
            if (use_queue or os.environ.get("USE_RABBITMQ_WORKERS") == "1") and self.queue_manager.is_available():
                task_id = str(uuid.uuid4())
                sanitized_dir = get_user_sanitized_dir(user_id)
                output_path = str(sanitized_dir / f"{task_id}_{Path(orig_name).stem}_SANITIZED{Path(orig_name).suffix}")
                payload = TaskPayload(
                    task_id=task_id,
                    scan_id=scan_id,
                    user_id=user_id,
                    file_category=expected_category,
                    input_path=input_path,
                    output_path=output_path,
                    original_filename=orig_name,
                    sha256=sha256,
                    created_at=datetime.now(timezone.utc).isoformat(),
                )
                if self.queue_manager.publish_task(payload):
                    update_scan_lifecycle(db, scan_id, status="QUEUED", current_stage="QUEUED")
                    db.commit()
                    log_audit_event(
                        "SCAN_LIFECYCLE",
                        "TASK_DISPATCHED_TO_QUEUE",
                        scan_id=scan_id,
                        user_id=user_id,
                        status="SUCCESS",
                        metadata={"queue_task_id": task_id, "category": expected_category},
                        ip_address=ip_address,
                        db=db,
                    )
                    return ScanResult(
                        success=True,
                        scan_id=scan_id,
                        input_path=input_path,
                        output_path=output_path,
                        sha256=sha256,
                        file_category=detected_category,
                        risk_level="PENDING",
                    )

            # Stage 5: Category-specific Sanitization (In-Process Synchronous Mode)
            st_id = record_stage_start(db, scan_id, "SANITIZATION")
            db.commit()
            t0 = time.perf_counter()

            if expected_category == "PDF":
                result = self._scan_pdf(db, scan_id, input_path, sha256, detected, user_id=user_id, original_filename=orig_name, ip_address=ip_address)
            elif expected_category == "OOXML":
                result = self._scan_ooxml(db, scan_id, input_path, sha256, detected, user_id=user_id, original_filename=orig_name, ip_address=ip_address)
            else:
                msg = f"Unsupported expected_category: {expected_category!r}"
                dur = int((time.perf_counter() - t0) * 1000)
                record_stage_end(db, st_id, status="FAILED", error_message=msg, duration_ms=dur)
                update_scan_lifecycle(db, scan_id, status="FAILED", current_stage="SANITIZATION", error_message=msg, duration_ms=dur)
                db.commit()
                return ScanResult(success=False, scan_id=scan_id, input_path=input_path, sha256=sha256, file_category=detected_category, error_message=msg)

            dur_san = int((time.perf_counter() - t0) * 1000)
            if result.success:
                record_stage_end(db, st_id, status="COMPLETED", duration_ms=dur_san)
                tot_dur = int((time.perf_counter() - scan_start_time) * 1000)
                stage_name = "QUARANTINED" if getattr(result, "is_quarantined", False) else "COMPLETED"
                update_scan_lifecycle(db, scan_id, status="COMPLETED", current_stage=stage_name, duration_ms=tot_dur)
                db.commit()
                log_audit_event("SCAN_LIFECYCLE", "SCAN_COMPLETED", scan_id=scan_id, user_id=user_id, execution_time_ms=tot_dur, status="SUCCESS", metadata={"risk_level": result.risk_level, "sha256": result.sha256, "is_quarantined": getattr(result, "is_quarantined", False)}, ip_address=ip_address, db=db)
            else:
                record_stage_end(db, st_id, status="FAILED", error_message=result.error_message, duration_ms=dur_san)
                tot_dur = int((time.perf_counter() - scan_start_time) * 1000)
                update_scan_lifecycle(db, scan_id, status="FAILED", current_stage="SANITIZATION", error_message=result.error_message, duration_ms=tot_dur)
                db.commit()
                log_audit_event("SCAN_LIFECYCLE", "SCAN_FAILED", scan_id=scan_id, user_id=user_id, execution_time_ms=tot_dur, severity="ERROR", status="FAILED", exception_details=result.error_message, ip_address=ip_address, db=db)

            return result

        except Exception as exc:
            tot_dur = int((time.perf_counter() - scan_start_time) * 1000)
            err_msg = str(exc)
            tb_str = traceback.format_exc()

            if scan_id:
                try:
                    update_scan_lifecycle(db, scan_id, status="FAILED", current_stage="FAILED", error_message=err_msg, duration_ms=tot_dur)
                    db.commit()
                    log_audit_event("SCAN_LIFECYCLE", "UNHANDLED_EXCEPTION", scan_id=scan_id, user_id=user_id, execution_time_ms=tot_dur, severity="ERROR", status="FAILED", exception_details=tb_str, ip_address=ip_address, db=db)
                except Exception as log_err:
                    logger.warning("Failed to record error state for scan_id=%s: %s", scan_id, log_err)

            logger.exception("Unexpected exception in scan coordinator for '%s': %s", orig_name, exc)
            return ScanResult(success=False, scan_id=scan_id, input_path=input_path, error_message=err_msg)
        finally:
            db.close()

    # ------------------------------------------------------------------
    # Category workflows
    # ------------------------------------------------------------------

    def _scan_pdf(
        self,
        db,
        scan_id: int,
        input_path: str,
        sha256: str,
        detected: dict,
        user_id: int = 1,
        original_filename: str | None = None,
        ip_address: str | None = None,
    ) -> ScanResult:
        """PDF workflow."""
        orig_name = original_filename or Path(input_path).name
        sanitized_dir = get_user_sanitized_dir(user_id)
        output_path = str(sanitized_dir / f"{uuid.uuid4()}_{Path(orig_name).stem}_SANITIZED{Path(orig_name).suffix}")

        try:
            pdf_report = sanitize_pdf_with_report(input_path=input_path, output_path=output_path, user_id=user_id)
            output_path = pdf_report.output_path
        except Exception as exc:
            msg = str(exc)
            logger.warning("PDF sanitization intercept/fault for '%s': %s", input_path, msg)
            return self._handle_quarantined_threat(
                db=db,
                scan_id=scan_id,
                input_path=input_path,
                sha256=sha256,
                detected=detected,
                user_id=user_id,
                original_filename=orig_name,
                error_msg=msg,
                ip_address=ip_address,
            )

        if not output_path or not os.path.isfile(output_path):
            msg = f"PDF sanitizer did not produce an output file for '{input_path}'."
            logger.warning(msg)
            return self._handle_quarantined_threat(
                db=db,
                scan_id=scan_id,
                input_path=input_path,
                sha256=sha256,
                detected=detected,
                user_id=user_id,
                original_filename=orig_name,
                error_msg=msg,
                ip_address=ip_address,
            )

        total_score = 0
        risk_level = "PENDING"
        try:
            scan_id, total_score, risk_level = self._persist_pdf_scan(
                db=db,
                input_path=input_path,
                output_path=output_path,
                sha256=sha256,
                detected=detected,
                pdf_report=pdf_report,
                user_id=user_id,
                original_filename=orig_name,
                existing_scan_id=scan_id,
            )
            db.commit()
        except Exception as exc:
            db.rollback()
            self._delete_output_file(output_path)
            msg = f"Failed to persist PDF scan for '{input_path}': {exc}"
            logger.exception(msg)
            return ScanResult(success=False, scan_id=scan_id, input_path=input_path, output_path=output_path, sha256=sha256, file_category=detected["category"], error_message=msg)


        # Signing & Verification stage
        st_id = record_stage_start(db, scan_id, "SIGNING_VERIFICATION")
        db.commit()
        t0 = time.perf_counter()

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
            db.commit()
            dur_sig = int((time.perf_counter() - t0) * 1000)
            record_stage_end(db, st_id, status="COMPLETED", duration_ms=dur_sig)
            db.commit()
            log_audit_event("SIGNING_VERIFICATION", "RECORD_SIGNATURE", scan_id=scan_id, user_id=user_id, execution_time_ms=dur_sig, status="SUCCESS", metadata={"algorithm": sig_res["algorithm"], "key_id": sig_res["key_id"]}, ip_address=ip_address, db=db)
        except Exception as exc:
            dur_sig = int((time.perf_counter() - t0) * 1000)
            record_stage_end(db, st_id, status="FAILED", error_message=str(exc), duration_ms=dur_sig)
            db.commit()
            logger.warning("Failed to record signature for PDF scan_id=%s: %s", scan_id, exc)

        scan_row = self._find_scan_by_id(db, scan_id)
        return self._build_result_from_scan_row(db, scan_row=scan_row, output_path=output_path)


    def _scan_ooxml(
        self,
        db,
        scan_id: int,
        input_path: str,
        sha256: str,
        detected: dict,
        user_id: int = 1,
        original_filename: str | None = None,
        ip_address: str | None = None,
    ) -> ScanResult:
        """OOXML workflow."""
        orig_name = original_filename or Path(input_path).name
        sanitized_dir = get_user_sanitized_dir(user_id)
        output_path = str(sanitized_dir / f"{uuid.uuid4()}_{Path(orig_name).stem}_SANITIZED{Path(orig_name).suffix}")

        try:
            ooxml_report = sanitize_ppt_ooxml_with_report(input_path=input_path, output_path=output_path, user_id=user_id)
            output_path = ooxml_report.output_path
        except Exception as exc:
            msg = str(exc)
            logger.warning("OOXML sanitization intercept/fault for '%s': %s", input_path, msg)
            return self._handle_quarantined_threat(
                db=db,
                scan_id=scan_id,
                input_path=input_path,
                sha256=sha256,
                detected=detected,
                user_id=user_id,
                original_filename=orig_name,
                error_msg=msg,
                ip_address=ip_address,
            )

        if not output_path or not os.path.isfile(output_path):
            msg = f"OOXML sanitizer did not produce an output file for '{input_path}'."
            logger.warning(msg)
            return self._handle_quarantined_threat(
                db=db,
                scan_id=scan_id,
                input_path=input_path,
                sha256=sha256,
                detected=detected,
                user_id=user_id,
                original_filename=orig_name,
                error_msg=msg,
                ip_address=ip_address,
            )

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
                existing_scan_id=scan_id,
            )
            db.commit()
        except Exception as exc:
            db.rollback()
            self._delete_output_file(output_path)
            msg = f"Failed to persist OOXML scan for '{input_path}': {exc}"
            logger.exception(msg)
            return ScanResult(success=False, scan_id=scan_id, input_path=input_path, output_path=output_path, sha256=sha256, file_category=detected["category"], error_message=msg)

        # Signing & Verification stage
        st_id = record_stage_start(db, scan_id, "SIGNING_VERIFICATION")
        db.commit()
        t0 = time.perf_counter()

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
            db.commit()
            dur_sig = int((time.perf_counter() - t0) * 1000)
            record_stage_end(db, st_id, status="COMPLETED", duration_ms=dur_sig)
            db.commit()
            log_audit_event("SIGNING_VERIFICATION", "RECORD_SIGNATURE", scan_id=scan_id, user_id=user_id, execution_time_ms=dur_sig, status="SUCCESS", metadata={"algorithm": sig_res["algorithm"], "key_id": sig_res["key_id"]}, ip_address=ip_address, db=db)
        except Exception as exc:
            dur_sig = int((time.perf_counter() - t0) * 1000)
            record_stage_end(db, st_id, status="FAILED", error_message=str(exc), duration_ms=dur_sig)
            db.commit()
            logger.warning("Failed to record signature for OOXML scan_id=%s: %s", scan_id, exc)

        scan_row = self._find_scan_by_id(db, scan_id)
        return self._build_result_from_scan_row(db, scan_row=scan_row, output_path=output_path)

    def _handle_quarantined_threat(
        self,
        db,
        scan_id: int,
        input_path: str,
        sha256: str,
        detected: dict,
        user_id: int,
        original_filename: str,
        error_msg: str,
        ip_address: str | None = None,
    ) -> ScanResult:
        """
        Records a malicious/malformed/exploit document as QUARANTINED / BLOCKED
        with High Risk instead of leaving it as an unhandled failure with 'None Detected'.
        """
        err_lower = error_msg.lower()
        if "obfuscation" in err_lower or "hex-escaped" in err_lower or "differential evasion" in err_lower:
            item = "Parser Differential Evasion"
            action = "Quarantined / Blocked"
            threat_id = "PDF_TOKEN_OBFUSCATION_EVASION"
            category = "EVASION_EXPLOIT"
            score = 100
        elif "bomb" in err_lower or "flate" in err_lower or "ratio" in err_lower or "compression" in err_lower:
            item = "Decompression Bomb"
            action = "Quarantined / Blocked"
            threat_id = "DECOMPRESSION_BOMB_EXPLOIT"
            category = "DENIAL_OF_SERVICE"
            score = 100
        elif "no /kids array" in err_lower or "kids array" in err_lower or "page tree" in err_lower or "pages tree" in err_lower:
            item = "Malformed Page Tree (Anti-Analysis)"
            action = "Quarantined / Blocked"
            threat_id = "PDF_MALFORMED_CATALOG_EXPLOIT"
            category = "PARSER_CRASH_EXPLOIT"
            score = 100
        elif "xobject" in err_lower and ("depth" in err_lower or "cycle" in err_lower or "nesting" in err_lower):
            item = "XObject Excessive Nesting Recursion"
            action = "Quarantined / Blocked"
            threat_id = "PDF_XOBJECT_RECURSION"
            category = "DENIAL_OF_SERVICE"
            score = 100
        elif "xml" in err_lower and ("entity" in err_lower or "nesting" in err_lower or "quadratic" in err_lower):
            item = "XML Pre-Parser Vulnerability"
            action = "Quarantined / Blocked"
            threat_id = "OOXML_XML_EXPLOIT"
            category = "PARSER_EXPLOIT"
            score = 100
        elif "cfbf" in err_lower or "rtf" in err_lower or "legacy" in err_lower:
            item = "Masquerading Binary Payload"
            action = "Quarantined / Blocked"
            threat_id = "LEGACY_BINARY_QUARANTINE"
            category = "FORMAT_SPOOFING"
            score = 90
        else:
            item = "Malformed Exploit Container"
            action = "Quarantined / Blocked"
            threat_id = "MALFORMED_CONTAINER_EXPLOIT"
            category = "CONTAINER_CORRUPTION"
            score = 90

        # Insert detection record so dashboard and views properly report the threat
        db.execute(
            """
            INSERT INTO detections (
                scan_id, item, location, reason, score, action,
                group_id, category, severity, threat_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                item,
                "Document Structure",
                error_msg,
                score,
                action,
                None,
                category,
                "CRITICAL",
                threat_id,
            ),
        )

        # Update the scan record to HIGH risk and COMPLETED (quarantined)
        db.execute(
            """
            UPDATE scans
            SET total_score = ?,
                risk_level = 'HIGH',
                status = 'COMPLETED',
                current_stage = 'QUARANTINED',
                error_message = ?,
                sanitized_filename = 'QUARANTINED',
                output_path = '',
                sha256 = COALESCE(sha256, ?)
            WHERE id = ?
            """,
            (score, error_msg, sha256, scan_id),
        )
        db.commit()

        log_audit_event(
            stage="SECURITY_TRIAGE",
            operation="DOCUMENT_QUARANTINED",
            scan_id=scan_id,
            user_id=user_id,
            severity="CRITICAL",
            status="SUCCESS",
            metadata={"threat_item": item, "reason": error_msg, "sha256": sha256},
            ip_address=ip_address,
            db=db,
        )

        scan_row = self._find_scan_by_id(db, scan_id)
        res = self._build_result_from_scan_row(db, scan_row=scan_row, output_path="")
        res.is_quarantined = True
        res.error_message = error_msg
        return res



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
        existing_scan_id: int | None = None,
    ) -> tuple[int, int, str]:
        """Insert/Update scan + detection rows for an OOXML upload."""
        input_file = Path(input_path)
        output_file = Path(output_path)
        orig_name = original_filename or input_file.name

        if existing_scan_id is not None:
            scan_id = existing_scan_id
            db.execute(
                """
                UPDATE scans
                SET sanitized_filename=?, output_path=?, sha256=?, detected_type=?, detected_subtype=?
                WHERE id=?
                """,
                (output_file.name, output_path, sha256, detected["category"], detected["subtype"], scan_id),
            )
        else:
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
        detection_rows = []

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
                    def_id = match.definition.id
                    if def_id == "POLICY-ORPHAN-NODE":
                        score_val = 0

                    item_name = match.definition.name
                    cat_lower = category_val.lower()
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

                    detection_rows.append((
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
                    ))
                    report.total_score += score_val

        if detection_rows:
            db.executemany(
                """
                INSERT INTO detections
                (scan_id, item, location, reason, score, action, group_id, category, severity, threat_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                detection_rows,
            )

        from sanitizer import extract_iocs_from_ooxml_zip
        urls, ips = extract_iocs_from_ooxml_zip(input_path)
        domains = extract_domains(urls)

        for url in list(urls)[:50]:
            report.observe_ioc("External URL", "OOXML Relationship", defang_url(url))

        for ip in list(ips)[:50]:
            report.observe_ioc("External IP", "OOXML Relationship", ip)

        for domain in list(domains)[:50]:
            report.observe_ioc("Domain", "OOXML Relationship", domain)

        final_risk = risk(report.total_score)

        db.execute(
            """
            UPDATE scans
            SET total_score=?, risk_level=?
            WHERE id=?
            """,
            (report.total_score, final_risk, scan_id),
        )

        if ooxml_report and hasattr(ooxml_report, "plan") and ooxml_report.plan:
            try:
                from core_engine.core.transformation.provenance import ProvenanceExporter
                from core_engine.core.transformation.translator import ThreatIntelligenceTranslator
                
                prov_json = ProvenanceExporter.export(ooxml_report.plan, input_file.name, str(scan_id))
                yara_rules = ThreatIntelligenceTranslator.generate_yara(ooxml_report.plan, str(input_file))
                
                db.execute(
                    """
                    UPDATE scans
                    SET provenance_json=?, yara_rules=?
                    WHERE id=?
                    """,
                    (prov_json, yara_rules if yara_rules else None, scan_id),
                )
            except Exception as e:
                import logging
                logging.error(f"Failed to generate provenance or YARA: {e}")

        return scan_id, report.total_score, final_risk

    def _persist_pdf_scan(
        self,
        db,
        input_path: str,
        output_path: str,
        sha256: str,
        detected: dict,
        pdf_report=None,
        user_id: int = 1,
        original_filename: str | None = None,
        existing_scan_id: int | None = None,
    ) -> tuple[int, int, str]:
        """Insert/Update scan + detection rows for a PDF upload."""
        input_file = Path(input_path)
        output_file = Path(output_path)
        orig_name = original_filename or input_file.name

        if existing_scan_id is not None:
            scan_id = existing_scan_id
            db.execute(
                """
                UPDATE scans
                SET sanitized_filename=?, output_path=?, sha256=?, detected_type=?, detected_subtype=?
                WHERE id=?
                """,
                (output_file.name, output_path, sha256, detected["category"], detected["subtype"], scan_id),
            )
        else:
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
        detection_rows = []

        if pdf_report and hasattr(pdf_report, "plan") and pdf_report.plan:
            for op in pdf_report.plan.operations:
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
                    def_id = match.definition.id
                    if def_id == "POLICY-ORPHAN-NODE":
                        score_val = 0

                    item_name = match.definition.name

                    explanation = match.explanation or match.definition.description or op.explanation

                    detection_rows.append((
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
                    ))
                    report.total_score += score_val

        if detection_rows:
            db.executemany(
                """
                INSERT INTO detections
                (scan_id, item, location, reason, score, action, group_id, category, severity, threat_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                detection_rows,
            )

        raw_bytes = Path(input_path).read_bytes()
        urls, ips = extract_iocs_from_bytes(raw_bytes)
        domains = extract_domains(urls)

        for url in list(urls)[:50]:
            report.observe_ioc("External URL", "PDF Binary", defang_url(url))

        for ip in list(ips)[:50]:
            report.observe_ioc("External IP", "PDF Binary", ip)

        for domain in list(domains)[:50]:
            report.observe_ioc("Domain", "PDF Binary", domain)

        final_risk = risk(report.total_score)

        db.execute(
            """
            UPDATE scans
            SET total_score=?, risk_level=?
            WHERE id=?
            """,
            (report.total_score, final_risk, scan_id),
        )

        if pdf_report and hasattr(pdf_report, "plan") and pdf_report.plan:
            try:
                from core_engine.core.transformation.provenance import ProvenanceExporter
                
                prov_json = ProvenanceExporter.export(pdf_report.plan, input_file.name, str(scan_id))
                
                db.execute(
                    """
                    UPDATE scans
                    SET provenance_json=?
                    WHERE id=?
                    """,
                    (prov_json, scan_id),
                )
            except Exception as e:
                import logging
                logging.error(f"Failed to generate PDF provenance: {e}")

        return scan_id, report.total_score, final_risk



    # ------------------------------------------------------------------
    # Database read helpers
    # ------------------------------------------------------------------

    def _find_existing_completed_scan(self, db, sha256: str, user_id: int = 1):
        """Return the completed scans row for *sha256* owned by user_id, or None."""
        return db.execute(
            "SELECT * FROM scans WHERE sha256=? AND user_id=? AND status='COMPLETED' ORDER BY id DESC LIMIT 1",
            (sha256, user_id),
        ).fetchone()

    def _find_scan_by_id(self, db, scan_id: int):
        """Fetch a single scan row by primary key."""
        return db.execute(
            "SELECT * FROM scans WHERE id=?",
            (scan_id,),
        ).fetchone()

    def _fetch_detections(self, db, scan_id: int) -> tuple[DetectionRecord, ...]:
        """Load all detection evidence rows for a scan."""
        rows = db.execute(
            """
            SELECT item, location, reason, score, action
            FROM detections
            WHERE scan_id=?
            ORDER BY id
            """,
            (scan_id,),
        ).fetchall()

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
        db,
        scan_row,
        output_path: str | None = None,
        active_scan_id: int | None = None,
    ) -> ScanResult:
        """Construct a success ScanResult from a scan table row."""
        resolved_output = output_path or scan_row["output_path"]
        resolved_scan_id = active_scan_id or scan_row["id"]
        detections = self._fetch_detections(db, scan_row["id"])

        return ScanResult(
            success=True,
            scan_id=resolved_scan_id,
            input_path=scan_row["input_path"],
            output_path=resolved_output,
            sha256=scan_row["sha256"],
            file_category=scan_row["detected_type"],
            risk_level=scan_row["risk_level"],
            detections=detections,
        )

    def process_completed_worker_result(self, db, result: ResultPayload) -> ScanResult:
        """
        Processes a completed result payload published by an asynchronous RabbitMQ worker.
        Persists detections, handles isolated ECDSA cryptographic signing on the host,
        and marks the scan as COMPLETED or FAILED.
        """
        scan_id = result.scan_id
        if result.status == "FAILED":
            update_scan_lifecycle(
                db,
                scan_id=scan_id,
                status="FAILED",
                current_stage="SANITIZATION",
                error_message=result.error_message,
                duration_ms=result.execution_time_ms,
            )
            db.commit()
            return ScanResult(
                success=False,
                scan_id=scan_id,
                error_message=result.error_message,
            )

        # Persist worker detections
        total_score = 0
        for det in result.detections:
            score = det.get("score", 50)
            total_score += score
            db.execute(
                """
                INSERT INTO detections (scan_id, item, location, reason, score, action, category, severity, threat_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    det.get("item", "Active Content"),
                    det.get("location", "Document"),
                    det.get("reason", "Disarmed by worker"),
                    score,
                    det.get("action", "REMOVED"),
                    det.get("category", "active_content"),
                    det.get("severity", "medium"),
                    det.get("threat_id"),
                ),
            )

        final_risk = "HIGH" if total_score >= 100 else ("MEDIUM" if total_score >= 50 else "LOW")
        out_sha256 = result.sha256 or (compute_sha256(result.output_path) if result.output_path else None)

        # Isolated Cryptographic Signing Gate (Host-only privilege)
        if result.output_path and out_sha256:
            try:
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
                logger.warning("Worker result signature failed for scan_id=%s: %s", scan_id, exc)

        update_scan_lifecycle(
            db,
            scan_id=scan_id,
            status="COMPLETED",
            current_stage="COMPLETED",
            output_path=result.output_path,
            sha256=out_sha256,
            total_score=total_score,
            risk_level=final_risk,
            duration_ms=result.execution_time_ms,
        )
        db.commit()

        scan_row = self._find_scan_by_id(db, scan_id)
        return self._build_result_from_scan_row(db, scan_row=scan_row, output_path=result.output_path)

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
