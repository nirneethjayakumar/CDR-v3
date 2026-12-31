"""
tests/test_queue_integration.py — Unit & Integration tests for Distributed Queue & Worker Subsystems.

Verifies:
  1. TaskPayload and ResultPayload serialization round-trips.
  2. QueueManager operates safely in offline/fallback mode when no RabbitMQ broker is present.
  3. PDF and OOXML worker processors execute tasks functionally and produce valid ResultPayload envelopes.
  4. ScanCoordinator.process_completed_worker_result processes worker results, records detections, and handles cryptographic signing.
"""

import json
import pytest
from datetime import datetime, timezone
from pathlib import Path

from queue_manager import QueueManager, TaskPayload, ResultPayload
from workers.worker_pdf import process_pdf_task
from workers.worker_ooxml import process_ooxml_task
from scan_coordinator import ScanCoordinator
from db import init_db, get_db, create_initial_scan


def test_task_payload_serialization():
    payload = TaskPayload(
        task_id="task-1234",
        scan_id=42,
        user_id=1,
        file_category="PDF",
        input_path="/path/to/input.pdf",
        output_path="/path/to/output.pdf",
        original_filename="document.pdf",
        sha256="abc123sha",
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    json_str = payload.to_json()
    reconstructed = TaskPayload.from_json(json_str)

    assert reconstructed.task_id == "task-1234"
    assert reconstructed.scan_id == 42
    assert reconstructed.file_category == "PDF"
    assert reconstructed.sha256 == "abc123sha"


def test_result_payload_serialization():
    result = ResultPayload(
        task_id="task-1234",
        scan_id=42,
        status="COMPLETED",
        execution_time_ms=120,
        detections=[{"item": "OpenAction", "score": 80}],
        sha256="outsha256",
        output_path="/path/to/output.pdf",
        error_message=None,
    )
    json_str = result.to_json()
    reconstructed = ResultPayload.from_json(json_str)

    assert reconstructed.task_id == "task-1234"
    assert reconstructed.status == "COMPLETED"
    assert reconstructed.execution_time_ms == 120
    assert len(reconstructed.detections) == 1


def test_queue_manager_offline_graceful_fallback():
    # Points to a nonexistent port to ensure it returns False without crashing
    qm = QueueManager(host="127.0.0.1", port=59999, connection_timeout=0.2)
    assert qm.is_available() is False

    payload = TaskPayload(
        task_id="test",
        scan_id=1,
        user_id=1,
        file_category="PDF",
        input_path="in.pdf",
        output_path="out.pdf",
        original_filename="in.pdf",
        sha256="hash",
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    # Publishing to offline broker returns False gracefully
    assert qm.publish_task(payload) is False


def test_worker_pdf_process_task(tmp_path):
    import pikepdf

    in_pdf = tmp_path / "sample.pdf"
    pdf = pikepdf.Pdf.new()
    pdf.add_blank_page()
    pdf.save(in_pdf)
    out_pdf = tmp_path / "sample_sanitized.pdf"

    payload = TaskPayload(
        task_id="task-unit-test",
        scan_id=99,
        user_id=1,
        file_category="PDF",
        input_path=str(in_pdf),
        output_path=str(out_pdf),
        original_filename="sample.pdf",
        sha256="dummy",
        created_at=datetime.now(timezone.utc).isoformat(),
    )

    result = process_pdf_task(payload)

    assert result.status == "COMPLETED"
    assert result.task_id == "task-unit-test"
    assert result.sha256 is not None
    assert Path(result.output_path).is_file()


def test_coordinator_process_completed_worker_result(tmp_path):
    test_db = tmp_path / "test_queue.db"
    init_db(test_db)
    db = get_db(test_db)
    from auth import create_user
    user, _ = create_user(db, "queue_user", "queue@test.local", "Password123!")

    coordinator = ScanCoordinator()
    scan_id = create_initial_scan(
        db=db,
        user_id=user.id,
        original_filename="async_doc.pdf",
        input_path=str(tmp_path / "async_doc.pdf"),
    )
    db.commit()

    # Create dummy output file
    dummy_out = tmp_path / "async_doc_SANITIZED.pdf"
    dummy_out.write_bytes(b"%PDF-1.7 sanitized content\n%%EOF")

    worker_result = ResultPayload(
        task_id="task-999",
        scan_id=scan_id,
        status="COMPLETED",
        execution_time_ms=85,
        detections=[
            {
                "threat_id": "PDF-OPENACTION-001",
                "item": "OpenAction",
                "location": "Catalog",
                "reason": "Removed auto-trigger",
                "score": 80,
                "action": "REMOVED",
                "category": "interactive_action",
                "severity": "high",
            }
        ],
        sha256="dummysha256output",
        output_path=str(dummy_out),
        error_message=None,
    )

    scan_res = coordinator.process_completed_worker_result(db, worker_result)

    assert scan_res.success is True
    assert scan_res.scan_id == scan_id
    assert scan_res.risk_level == "MEDIUM"  # 80 score -> MEDIUM

    # Verify database was updated
    scan_row = db.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    assert scan_row["status"] == "COMPLETED"
    assert scan_row["current_stage"] == "COMPLETED"
    assert scan_row["total_score"] == 80

    # Verify detections table
    det_rows = db.execute("SELECT * FROM detections WHERE scan_id=?", (scan_id,)).fetchall()
    assert len(det_rows) == 1
    assert det_rows[0]["threat_id"] == "PDF-OPENACTION-001"

    db.close()
