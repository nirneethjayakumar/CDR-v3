"""
tests/test_pdf_xobject_nesting.py
=================================
Tests for PDF Form XObject nesting depth limits and cycle detection safeguards.
"""

import pytest
import pikepdf
from pathlib import Path
from core_engine.pdf.cdr_engine import PdfCDREngine
from core_engine.pdf.builder import PdfGraphBuilder


def test_pdf_xobject_normal_nesting_preserved(tmp_path):
    """Test that legitimate Form XObject nesting (depth 2) is preserved without false positives."""
    pdf = pikepdf.new()
    page = pdf.add_blank_page()

    # Form 2 (child)
    form2 = pdf.make_stream(b"q 0.5 0.5 0.5 rg 0 0 50 50 re f Q")
    form2.stream_dict[pikepdf.Name.Type] = pikepdf.Name.XObject
    form2.stream_dict[pikepdf.Name.Subtype] = pikepdf.Name.Form
    form2.stream_dict[pikepdf.Name.BBox] = pikepdf.Array([0, 0, 50, 50])

    # Form 1 (parent, references Form 2)
    form1 = pdf.make_stream(b"/Fm2 Do")
    form1.stream_dict[pikepdf.Name.Type] = pikepdf.Name.XObject
    form1.stream_dict[pikepdf.Name.Subtype] = pikepdf.Name.Form
    form1.stream_dict[pikepdf.Name.BBox] = pikepdf.Array([0, 0, 100, 100])
    form1.stream_dict[pikepdf.Name.Resources] = pikepdf.Dictionary()
    form1.stream_dict.Resources[pikepdf.Name.XObject] = pikepdf.Dictionary()
    form1.stream_dict.Resources.XObject[pikepdf.Name.Fm2] = form2

    # Page references Form 1
    page.Resources = pikepdf.Dictionary()
    page.Resources[pikepdf.Name.XObject] = pikepdf.Dictionary()
    page.Resources.XObject[pikepdf.Name.Fm1] = form1

    test_pdf = tmp_path / "valid_nested_xobject.pdf"
    out_pdf = tmp_path / "valid_nested_out.pdf"
    pdf.save(test_pdf)

    engine = PdfCDREngine(disable_allowlist=True)
    report = engine.sanitize_with_report(str(test_pdf), str(out_pdf))

    depth_matches = [m for m in report.threat_matches if m.definition.id in ("PDF-XOBJECT-NESTING-001", "PDF-XOBJECT-CYCLE-001")]
    assert len(depth_matches) == 0, "Legitimate depth 2 nesting should not trigger threat detection"

    # Both Form1 and Form2 should exist in sanitized output
    assert out_pdf.exists()
    with pikepdf.open(out_pdf) as sanitized:
        assert pikepdf.Name.XObject in sanitized.pages[0].Resources
        assert pikepdf.Name.Fm1 in sanitized.pages[0].Resources.XObject


def test_pdf_xobject_excessive_nesting_depth_detection(tmp_path):
    """Test that Form XObjects nested beyond MAX_PDF_XOBJECT_NESTING_DEPTH (8) are detected and severed."""
    pdf = pikepdf.new()
    page = pdf.add_blank_page()

    # Construct a chain of 10 nested Form XObjects: Form0 -> Form1 -> ... -> Form9
    forms = []
    for i in range(10):
        f = pdf.make_stream(f"/Fm{i+1} Do".encode("ascii"))
        f.stream_dict[pikepdf.Name.Type] = pikepdf.Name.XObject
        f.stream_dict[pikepdf.Name.Subtype] = pikepdf.Name.Form
        f.stream_dict[pikepdf.Name.BBox] = pikepdf.Array([0, 0, 100, 100])
        f.stream_dict[pikepdf.Name.Resources] = pikepdf.Dictionary()
        f.stream_dict.Resources[pikepdf.Name.XObject] = pikepdf.Dictionary()
        forms.append(f)

    # Link each form to the next
    for i in range(9):
        forms[i].stream_dict.Resources.XObject[pikepdf.Name(f"/Fm{i+1}")] = forms[i+1]

    # Attach Form0 to the page
    page.Resources = pikepdf.Dictionary()
    page.Resources[pikepdf.Name.XObject] = pikepdf.Dictionary()
    page.Resources.XObject[pikepdf.Name.Fm0] = forms[0]

    test_pdf = tmp_path / "deep_xobject_chain.pdf"
    out_pdf = tmp_path / "deep_xobject_out.pdf"
    pdf.save(test_pdf)

    engine = PdfCDREngine(disable_allowlist=True)
    report = engine.sanitize_with_report(str(test_pdf), str(out_pdf))

    matched_ids = [m.definition.id for m in report.threat_matches]
    assert "PDF-XOBJECT-NESTING-001" in matched_ids, "Excessive nesting depth must be detected"

    # Ensure sanitized PDF wrote successfully and excessive depth was severed
    assert out_pdf.exists()
    with pikepdf.open(out_pdf) as sanitized:
        assert sanitized.pages[0] is not None


def test_pdf_xobject_cycle_detection(tmp_path):
    """Test that circular Form XObject references are detected and severed without infinite recursion."""
    pdf = pikepdf.new()
    page = pdf.add_blank_page()

    # Form A
    form_a = pdf.make_stream(b"/FmB Do")
    form_a.stream_dict[pikepdf.Name.Type] = pikepdf.Name.XObject
    form_a.stream_dict[pikepdf.Name.Subtype] = pikepdf.Name.Form
    form_a.stream_dict[pikepdf.Name.BBox] = pikepdf.Array([0, 0, 100, 100])
    form_a.stream_dict[pikepdf.Name.Resources] = pikepdf.Dictionary()
    form_a.stream_dict.Resources[pikepdf.Name.XObject] = pikepdf.Dictionary()

    # Form B
    form_b = pdf.make_stream(b"/FmA Do")
    form_b.stream_dict[pikepdf.Name.Type] = pikepdf.Name.XObject
    form_b.stream_dict[pikepdf.Name.Subtype] = pikepdf.Name.Form
    form_b.stream_dict[pikepdf.Name.BBox] = pikepdf.Array([0, 0, 100, 100])
    form_b.stream_dict[pikepdf.Name.Resources] = pikepdf.Dictionary()
    form_b.stream_dict.Resources[pikepdf.Name.XObject] = pikepdf.Dictionary()

    # Form A -> Form B -> Form A (Cycle!)
    form_a.stream_dict.Resources.XObject[pikepdf.Name.FmB] = form_b
    form_b.stream_dict.Resources.XObject[pikepdf.Name.FmA] = form_a

    # Attach to Page
    page.Resources = pikepdf.Dictionary()
    page.Resources[pikepdf.Name.XObject] = pikepdf.Dictionary()
    page.Resources.XObject[pikepdf.Name.FmA] = form_a

    test_pdf = tmp_path / "cyclic_xobject.pdf"
    out_pdf = tmp_path / "cyclic_xobject_out.pdf"
    pdf.save(test_pdf)

    engine = PdfCDREngine(disable_allowlist=True)
    report = engine.sanitize_with_report(str(test_pdf), str(out_pdf))

    matched_ids = [m.definition.id for m in report.threat_matches]
    assert "PDF-XOBJECT-CYCLE-001" in matched_ids, "Cyclic reference must be detected"

    assert out_pdf.exists()
