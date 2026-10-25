"""
tests/test_pdfid_screener.py — Tests for PDFID Pre-Parser Triage Screener.

Verifies:
  1. Benign PDFs pass triage screener with LOW risk.
  2. PDFs with JavaScript / OpenAction pass triage with HIGH risk level.
  3. PDFs with excessive hex-encoded token obfuscation are rejected before parsing.
  4. PDFs with /ObjStm stream bombs are rejected before parsing.
  5. Integration with PdfCDREngine raises PDFPreTriageError without invoking pikepdf on bombs.
"""

import pytest
from pathlib import Path
from core_engine.pdf.screener import (
    PDFIDScreener,
    PDFIDReport,
    PDFPreTriageError,
)
from core_engine.pdf.cdr_engine import PdfCDREngine


def test_screener_on_clean_pdf(tmp_path):
    pdf_content = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Count 0 >>\nendobj\nxref\n0 3\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \ntrailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n107\n%%EOF"
    pdf_file = tmp_path / "clean.pdf"
    pdf_file.write_bytes(pdf_content)

    screener = PDFIDScreener()
    report = screener.inspect(pdf_file)

    assert report.is_safe_to_parse is True
    assert report.risk_level == "LOW"
    assert report.obfuscation_count == 0
    assert report.tag_counts.get("/JavaScript", 0) == 0


def test_screener_flags_active_content(tmp_path):
    pdf_content = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /OpenAction 3 0 R >>\nendobj\n3 0 obj\n<< /S /JavaScript /JS (app.alert('test');) >>\nendobj\n%%EOF"
    pdf_file = tmp_path / "active.pdf"
    pdf_file.write_bytes(pdf_content)

    screener = PDFIDScreener()
    report = screener.inspect(pdf_file)

    assert report.is_safe_to_parse is True
    assert report.risk_level == "HIGH"
    assert report.tag_counts.get("/JavaScript", 0) == 1
    assert report.tag_counts.get("/OpenAction", 0) == 1


def test_screener_rejects_hex_name_obfuscation(tmp_path):
    # Construct a PDF containing multiple hex-escaped names designed to bypass static scanners
    obfuscated_names = b" ".join([f"/#4a#{i:02x}test".encode("ascii") for i in range(15)])
    pdf_content = b"%PDF-1.7\n1 0 obj\n<< " + obfuscated_names + b" >>\nendobj\n%%EOF"
    pdf_file = tmp_path / "obfuscated.pdf"
    pdf_file.write_bytes(pdf_content)

    screener = PDFIDScreener(max_hex_obfuscations=5)
    report = screener.inspect(pdf_file)

    assert report.is_safe_to_parse is False
    assert report.risk_level == "CRITICAL"
    assert "Abnormal PDF token obfuscation detected" in report.rejection_reason


def test_screener_rejects_objstm_bomb(tmp_path):
    # Construct a PDF with excessive /ObjStm references
    objstm_tags = b" ".join([b"/ObjStm 12 0 R" for _ in range(60)])
    pdf_content = b"%PDF-1.7\n1 0 obj\n<< " + objstm_tags + b" >>\nendobj\n%%EOF"
    pdf_file = tmp_path / "objstm_bomb.pdf"
    pdf_file.write_bytes(pdf_content)

    screener = PDFIDScreener(max_objstm_count=50)
    report = screener.inspect(pdf_file)

    assert report.is_safe_to_parse is False
    assert report.risk_level == "CRITICAL"
    assert "Object stream bomb detected" in report.rejection_reason


def test_pdf_cdr_engine_fails_closed_on_screener_rejection(tmp_path):
    # Excessive obfuscations must be rejected with PDFPreTriageError without crashing
    obfuscated_names = b" ".join([f"/#4a#{i:02x}test".encode("ascii") for i in range(20)])
    pdf_content = b"%PDF-1.7\n1 0 obj\n<< " + obfuscated_names + b" >>\nendobj\n%%EOF"
    pdf_file = tmp_path / "malicious_bomb.pdf"
    pdf_file.write_bytes(pdf_content)

    engine = PdfCDREngine(disable_allowlist=True)
    with pytest.raises(PDFPreTriageError) as exc_info:
        engine.sanitize_with_report(str(pdf_file), str(tmp_path / "out.pdf"))

    assert "Abnormal PDF token obfuscation detected" in str(exc_info.value)
