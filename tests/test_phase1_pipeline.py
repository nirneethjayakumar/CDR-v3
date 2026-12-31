"""
tests/test_phase1_pipeline.py — Unit & Integration Tests for Phase 1 Subsystems.

Validates Persistent Scan Lifecycle, Structured Audit Trail, Security Hardening,
and Rate Limiting.
"""

from __future__ import annotations

import tempfile
import time
from pathlib import Path
import pytest

from db import (
    get_db,
    get_scan_stages,
    get_user_audit_logs,
    get_user_scans,
    init_db,
)
from rate_limiter import InMemoryRateLimiter
from scan_coordinator import ScanCoordinator
from security import sanitize_upload_filename, verify_safe_path, validate_file_size
from structured_logger import log_audit_event


@pytest.fixture
def temp_db(tmp_path):
    db_path = tmp_path / "test_cdr.db"
    init_db(db_path)
    db = get_db(db_path)
    try:
        from auth import create_user
        create_user(db, "phase1_user", "phase1@test.local", "Password123!")
    finally:
        db.close()
    return db_path


def test_persistent_scan_lifecycle_and_stages(temp_db, tmp_path):
    import pikepdf
    coordinator = ScanCoordinator()

    # Create valid PDF file
    dummy_pdf = tmp_path / "sample.pdf"
    pdf = pikepdf.Pdf.new()
    pdf.add_blank_page()
    pdf.save(dummy_pdf)

    res = coordinator.scan(
        input_path=str(dummy_pdf),
        expected_category="PDF",
        user_id=1,
        original_filename="sample.pdf",
    )

    assert res.success is True
    assert res.scan_id is not None

    db = get_db(temp_db)
    try:
        scans = get_user_scans(db, user_id=1)
        assert len(scans) >= 1
        scan_row = scans[0]
        assert scan_row["id"] == res.scan_id
        assert scan_row["status"] == "COMPLETED"
        assert scan_row["current_stage"] == "COMPLETED"

        stages = get_scan_stages(db, res.scan_id)
        stage_names = [s["stage_name"] for s in stages]
        assert "VERIFICATION" in stage_names
        assert "CLASSIFICATION" in stage_names
        assert "HASH_DEDUPLICATION" in stage_names
        assert "SANITIZATION" in stage_names
    finally:
        db.close()


def test_fail_safe_scan_record_retention_on_mismatch(temp_db, tmp_path):
    coordinator = ScanCoordinator()

    # Create dummy PDF but claim it is OOXML
    dummy_file = tmp_path / "fake.pptx"
    dummy_file.write_bytes(b"%PDF-1.7 spoofed pdf header\n")

    res = coordinator.scan(
        input_path=str(dummy_file),
        expected_category="OOXML",
        user_id=1,
        original_filename="fake.pptx",
    )

    assert res.success is False
    assert res.scan_id is not None  # Scan ID MUST exist! Scan record did not disappear!

    db = get_db(temp_db)
    try:
        scans = get_user_scans(db, user_id=1)
        assert len(scans) >= 1
        scan_row = [s for s in scans if s["id"] == res.scan_id][0]
        assert scan_row["status"] == "FAILED"
        assert scan_row["current_stage"] in ("VERIFICATION", "CATEGORY_GUARD", "TYPE_VALIDATION")
        assert len(scan_row["error_message"]) > 0
    finally:
        db.close()


def test_structured_audit_trail_logging(temp_db):
    db = get_db(temp_db)
    try:
        log_audit_event(
            stage="SECURITY_TEST",
            operation="UNIT_TEST_OP",
            scan_id=999,
            user_id=1,
            execution_time_ms=42,
            severity="INFO",
            status="SUCCESS",
            metadata={"test_key": "test_val"},
            ip_address="127.0.0.1",
            db=db,
        )

        logs = get_user_audit_logs(db, user_id=1)
        assert len(logs) == 1
        log_row = logs[0]
        assert log_row["stage"] == "SECURITY_TEST"
        assert log_row["operation"] == "UNIT_TEST_OP"
        assert log_row["execution_time_ms"] == 42
        assert log_row["ip_address"] == "127.0.0.1"
    finally:
        db.close()


def test_security_path_traversal_protection(tmp_path):
    base_dir = tmp_path / "user_dir"
    base_dir.mkdir()

    safe_file = base_dir / "safe.pdf"
    safe_file.touch()

    # Valid path should pass
    resolved = verify_safe_path(safe_file, base_dir)
    assert resolved == safe_file.resolve()

    # Traversal attempt outside base_dir should raise ValueError
    unsafe_file = base_dir / "../outside.pdf"
    with pytest.raises(ValueError, match="Path traversal detected"):
        verify_safe_path(unsafe_file, base_dir)


def test_security_filename_sanitization():
    clean, ext, valid = sanitize_upload_filename("../../etc/passwd.pdf")
    assert clean == "passwd.pdf"
    assert ext == ".pdf"
    assert valid is True

    clean_exe, ext_exe, valid_exe = sanitize_upload_filename("malware.exe")
    assert clean_exe == "malware.exe"
    assert ext_exe == ".exe"
    assert valid_exe is False


def test_in_memory_rate_limiter():
    limiter = InMemoryRateLimiter()

    # 3 requests allowed in 10 second window
    route = "test_endpoint"
    client = "user_1"

    a1, _, _ = limiter.is_allowed(route, client, limit=3, window_sec=10)
    a2, _, _ = limiter.is_allowed(route, client, limit=3, window_sec=10)
    a3, _, _ = limiter.is_allowed(route, client, limit=3, window_sec=10)
    assert a1 and a2 and a3

    # 4th request should be throttled
    a4, count, retry_after = limiter.is_allowed(route, client, limit=3, window_sec=10)
    assert a4 is False
    assert count == 3
    assert retry_after > 0
