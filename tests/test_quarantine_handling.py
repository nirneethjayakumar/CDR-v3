"""
tests/test_quarantine_handling.py
=================================
Verifies that:
1. Pre-triage intercepts, malformed page trees, and parser faults are gracefully
   quarantined with High Risk and explicit threat records (never 'None Detected').
2. Multiple pages referencing the same Form XObject do not trigger DuplicateNodeError.
"""

import os
import shutil
import tempfile
from pathlib import Path
import pytest
import pikepdf
from pikepdf import Pdf, Dictionary, Name, Stream, Array

from db import get_db, init_db, get_user_cdr_logs
from scan_coordinator import ScanCoordinator
from core_engine.pdf.builder import PdfGraphBuilder
from core_engine.pdf.screener import PDFPreTriageError


@pytest.fixture
def temp_cdr_env():
    temp_dir = tempfile.mkdtemp(prefix="cdr_quarantine_test_")
    os.environ["CDR_BASE_DIR"] = temp_dir
    db_path = Path(temp_dir) / "db" / "cdr.db"
    init_db(db_path)
    db = get_db(db_path)
    try:
        from auth import create_user
        create_user(db, "quarantine_user", "quarantine@test.local", "Password123!")
    finally:
        db.close()
    yield temp_dir, db_path
    shutil.rmtree(temp_dir, ignore_errors=True)


def test_shared_xobject_no_duplicate_error():
    """Verify that multiple pages referencing the same Form XObject do not crash with DuplicateNodeError."""
    pdf = Pdf.new()
    
    # Create a shared Form XObject stream
    form_stream = pdf.make_stream(b"q 1 0 0 1 0 0 cm /Form Do Q")
    form_stream[Name.Type] = Name.XObject
    form_stream[Name.Subtype] = Name.Form
    form_stream[Name.BBox] = Array([0, 0, 100, 100])
    
    # Page 1
    page1 = pdf.add_blank_page(page_size=(200, 200))
    res1 = Dictionary()
    xobjs1 = Dictionary()
    xobjs1[Name("/F1")] = form_stream
    res1[Name.XObject] = xobjs1
    page1[Name.Resources] = res1
    
    # Page 2 references the exact same Form XObject
    page2 = pdf.add_blank_page(page_size=(200, 200))
    res2 = Dictionary()
    xobjs2 = Dictionary()
    xobjs2[Name("/SharedF1")] = form_stream
    res2[Name.XObject] = xobjs2
    page2[Name.Resources] = res2
    
    # Building graph should succeed without DuplicateNodeError
    builder = PdfGraphBuilder(pdf)
    graph = builder.build()
    assert graph is not None


def test_quarantine_obfuscated_pdf_via_coordinator(temp_cdr_env):
    """Verify that an obfuscated PDF gets quarantined with High Risk instead of failing with None Detected."""
    temp_dir, db_path = temp_cdr_env
    
    # Create a raw file simulating hex-escaped token evasion (50+ hex-escaped names)
    obfuscated_pdf = Path(temp_dir) / "obfuscated_sample.pdf"
    content = b"%PDF-1.7\n1 0 obj\n<< "
    for i in range(40):
        content += f"/#4a#61#76#61{i} (payload)\n".encode()
    content += b">> \nendobj\ntrailer << /Root 1 0 R >>\n%%EOF\n"
    obfuscated_pdf.write_bytes(content)
    
    coordinator = ScanCoordinator()
    result = coordinator.scan(
        input_path=str(obfuscated_pdf),
        expected_category="PDF",
        user_id=1,
        original_filename="obfuscated_sample.pdf"
    )
    
    assert result.success is True
    assert result.is_quarantined is True
    assert result.risk_level == "HIGH"
    
    # Check DB logs
    db = get_db(db_path)
    try:
        logs = get_user_cdr_logs(db, user_id=1)
        assert len(logs) >= 1
        log_entry = [l for l in logs if l["original_filename"] == "obfuscated_sample.pdf"][0]
        assert log_entry["threat_found"] is not None
        assert "Evasion" in log_entry["threat_found"] or "Obfuscation" in log_entry["threat_found"] or "Exploit" in log_entry["threat_found"]
        assert "Quarantined" in log_entry["action"]
        assert log_entry["risk_level"] == "HIGH"
    finally:
        db.close()


def test_quarantine_corrupt_page_tree_via_coordinator(temp_cdr_env):
    """Verify that a malformed PDF with no /Kids array gets quarantined with High Risk."""
    temp_dir, db_path = temp_cdr_env
    
    corrupt_pdf = Path(temp_dir) / "no_kids_sample.pdf"
    # Malformed PDF with Catalog pointing to Pages without Kids array
    raw = (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Count 0 >> endobj\n"
        b"xref\n0 3\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n"
        b"trailer << /Size 3 /Root 1 0 R >>\nstartxref\n106\n%%EOF\n"
    )
    corrupt_pdf.write_bytes(raw)
    
    coordinator = ScanCoordinator()
    result = coordinator.scan(
        input_path=str(corrupt_pdf),
        expected_category="PDF",
        user_id=1,
        original_filename="no_kids_sample.pdf"
    )
    
    assert result.success is True
    assert result.is_quarantined is True
    assert result.risk_level == "HIGH"
    
    # Check DB logs
    db = get_db(db_path)
    try:
        logs = get_user_cdr_logs(db, user_id=1)
        assert len(logs) >= 1
        log_entry = [l for l in logs if l["original_filename"] == "no_kids_sample.pdf"][0]
        assert log_entry["threat_found"] is not None
        assert "Quarantined" in log_entry["action"]
        assert log_entry["risk_level"] == "HIGH"
    finally:
        db.close()

