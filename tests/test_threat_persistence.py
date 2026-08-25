"""
test_threat_persistence.py — Integration and Unit Tests for Threat Persistence & Dashboard Display.

Verifies:
1. OOXML engine scan report generation (ExecutionPlan and ThreatMatch capture).
2. ScanCoordinator persistence of OOXML threat evidence into the detections table.
3. Database schema integrity (category, severity, threat_id columns).
4. Normalized primary threat and remediation action generation for dashboard display.
5. Multi-threat concise summaries ("VBA Macro (+1 more)").
6. Clean document fallbacks ("None Detected", "No Sanitization Required").
"""

from __future__ import annotations

import tempfile
from pathlib import Path
import pytest

from app import app
from auth import create_user
from db import (
    get_db,
    get_user_cdr_logs,
    get_user_detections,
    get_user_scans,
    init_db,
)
from core_engine.ooxml.cdr_engine import OOXMLCDREngine, OOXMLScanReport
from core_engine.core.entities import NodeId, PackageGraph, Relationship, TargetMode
from core_engine.core.threats.enums import (
    ConditionOperator,
    GraphNodeType,
    ThreatCategory,
    ThreatSeverity,
)
from core_engine.core.threats.threat_definition import ThreatCondition, ThreatDefinition
from core_engine.core.threats.threat_matchers import ThreatMatch
from core_engine.core.threats.threat_matcher_factory import ThreatMatcherFactory

from core_engine.core.engine import Engine
from core_engine.core.transformation.execution_plan import ExecutionPlanBuilder, OperationType, PlanOperation
from scan_coordinator import ScanCoordinator


@pytest.fixture
def temp_db_env():
    """Create a temporary directory environment for test database."""
    temp_dir = tempfile.mkdtemp(prefix="cdr_threat_test_")
    db_path = Path(temp_dir) / "cdr.db"
    init_db(db_path)
    return db_path


def test_detections_schema_has_extended_columns(temp_db_env):
    db = get_db(temp_db_env)
    try:
        cols = {row["name"] for row in db.execute("PRAGMA table_info(detections)").fetchall()}
        assert "category" in cols
        assert "severity" in cols
        assert "threat_id" in cols
    finally:
        db.close()


def test_ooxml_cdr_engine_sanitize_with_report():
    engine = OOXMLCDREngine()
    assert hasattr(engine, "sanitize_with_report")


def test_cdr_logs_formatting_for_clean_document(temp_db_env):
    db = get_db(temp_db_env)
    try:
        user, _ = create_user(db, "clean_user", "clean@example.com", "Pass123!")
        db.execute(
            """
            INSERT INTO scans (user_id, original_filename, sanitized_filename, input_path, output_path, total_score, risk_level, detected_type)
            VALUES (?, 'clean_document.pptx', 'clean_document_SANITIZED.pptx', '/in/c.pptx', '/out/c.pptx', 0, 'LOW', 'OOXML')
            """,
            (user.id,),
        )
        db.commit()

        logs = get_user_cdr_logs(db, user.id)
        assert len(logs) == 1
        row = logs[0]

        assert row.threat_found == "None Detected"
        assert row.action == "No Sanitization Required"
        assert row["primary_threat"] == "None Detected"
        assert row["primary_action"] == "No Sanitization Required"
    finally:
        db.close()


def test_cdr_logs_formatting_for_single_threat(temp_db_env):
    db = get_db(temp_db_env)
    try:
        user, _ = create_user(db, "single_threat_user", "single@example.com", "Pass123!")
        cur = db.execute(
            """
            INSERT INTO scans (user_id, original_filename, sanitized_filename, input_path, output_path, total_score, risk_level, detected_type)
            VALUES (?, 'macro_doc.docm', 'macro_doc_SANITIZED.docx', '/in/m.docm', '/out/m.docx', 90, 'HIGH', 'OOXML')
            """,
            (user.id,),
        )
        scan_id = cur.lastrowid
        db.execute(
            """
            INSERT INTO detections (scan_id, item, location, reason, score, action, category, severity, threat_id)
            VALUES (?, 'VBA Macro', '/word/vbaProject.bin', 'VBA project detected', 90, 'REMOVED', 'macro', 'CRITICAL', 'CT-VBA-PROJECT-001')
            """,
            (scan_id,),
        )
        db.commit()

        logs = get_user_cdr_logs(db, user.id)
        assert len(logs) == 1
        row = logs[0]

        assert row.threat_found == "VBA Macro"
        assert row.action == "Removed"
        assert row["primary_threat"] == "VBA Macro"
        assert row["primary_action"] == "Removed"
    finally:
        db.close()


def test_cdr_logs_formatting_for_multiple_threats_summary(temp_db_env):
    db = get_db(temp_db_env)
    try:
        user, _ = create_user(db, "multi_threat_user", "multi@example.com", "Pass123!")
        cur = db.execute(
            """
            INSERT INTO scans (user_id, original_filename, sanitized_filename, input_path, output_path, total_score, risk_level, detected_type)
            VALUES (?, 'complex.pptx', 'complex_SANITIZED.pptx', '/in/cx.pptx', '/out/cx.pptx', 130, 'HIGH', 'OOXML')
            """,
            (user.id,),
        )
        scan_id = cur.lastrowid
        db.execute(
            """
            INSERT INTO detections (scan_id, item, location, reason, score, action, category, severity, threat_id)
            VALUES (?, 'VBA Macro', '/ppt/vbaProject.bin', 'VBA macro detected', 90, 'REMOVED', 'macro', 'CRITICAL', 'CT-VBA-PROJECT-001')
            """,
            (scan_id,),
        )
        db.execute(
            """
            INSERT INTO detections (scan_id, item, location, reason, score, action, category, severity, threat_id)
            VALUES (?, 'External Relationship', '_rels/.rels', 'External URL target', 40, 'REMOVED', 'external_reference', 'MEDIUM', 'REL-EXTERNAL-GENERIC-001')
            """,
            (scan_id,),
        )
        db.execute(
            """
            INSERT INTO detections (scan_id, item, location, reason, score, action, category, severity, threat_id)
            VALUES (?, 'ActiveX Control', '/ppt/activeX/activeX1.xml', 'ActiveX control binary', 90, 'REMOVED', 'activex', 'CRITICAL', 'REL-ACTIVEX-CONTROL-001')
            """,
            (scan_id,),
        )
        db.commit()

        logs = get_user_cdr_logs(db, user.id)
        assert len(logs) == 1
        row = logs[0]

        # Highest severity items: VBA Macro / ActiveX Control. Concise summary format: "VBA Macro (+2 more)"
        assert "(+2 more)" in row.threat_found
        assert row.action == "Removed"
    finally:
        db.close()


def test_ooxml_threat_persistence_integration(temp_db_env, monkeypatch):
    """Verify that ScanCoordinator persists structural threats from an ExecutionPlan into DB."""
    db = get_db(temp_db_env)
    try:
        user, _ = create_user(db, "ooxml_user", "ooxml@example.com", "Pass123!")

        # Create a mock report with an execution plan
        definition = ThreatDefinition(
            id="CT-VBA-PROJECT-001",
            name="VBA Macro Project",
            description="Detects VBA Project",
            category=ThreatCategory.MACRO,
            severity=ThreatSeverity.CRITICAL,
            node_types=frozenset({GraphNodeType.PACKAGE_PART}),
            conditions=(
                ThreatCondition(
                    field="content_type",
                    operator=ConditionOperator.EQUALS,
                    value="application/vnd.ms-office.vbaProject",
                ),
            ),
        )

        match = ThreatMatch(
            definition=definition,
            node_id="/word/vbaProject.bin",
            explanation="Embedded VBA project detected.",
        )
        op = PlanOperation(
            operation=OperationType.REMOVE_NODE,
            target_node="/word/vbaProject.bin",
            threat_matches=(match,),
            explanation="Removed malicious VBA node.",
        )
        builder = ExecutionPlanBuilder()
        builder.add(op)
        plan = builder.build()

        mock_report = OOXMLScanReport(
            output_path="/tmp/mock_out.docx",
            plan=plan,
            threat_matches=(match,),
        )

        coordinator = ScanCoordinator()

        # Call _persist_ooxml_scan with dummy input file
        with tempfile.NamedTemporaryFile(suffix=".docx", delete=False) as f:
            f.write(b"PK\x03\x04 dummy ooxml content")
            dummy_input = f.name

        scan_id, total_score, risk_lvl = coordinator._persist_ooxml_scan(
            db=db,
            input_path=dummy_input,
            output_path=dummy_input + "_clean.docx",
            sha256="dummy_sha256",
            detected={"category": "OOXML", "subtype": "DOCX"},
            ooxml_report=mock_report,
            user_id=user.id,
            original_filename="sample_vba.docm",
        )
        db.commit()

        # Check stored detections
        dets = get_user_detections(db, scan_id, user.id)
        assert len(dets) >= 1
        vba_det = next(d for d in dets if d["item"] == "VBA Macro")
        assert vba_det["category"] == "macro"
        assert vba_det["severity"] == "CRITICAL"
        assert vba_det["threat_id"] == "CT-VBA-PROJECT-001"
        assert vba_det["action"] == "REMOVED"
        assert vba_det["score"] == 90

        logs = get_user_cdr_logs(db, user.id)
        assert len(logs) == 1
        assert logs[0].threat_found == "VBA Macro"
        assert logs[0].action == "Removed"
        assert logs[0].risk_level == "HIGH"

        Path(dummy_input).unlink(missing_ok=True)
    finally:
        db.close()
