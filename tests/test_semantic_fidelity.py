"""
tests/test_semantic_fidelity.py
================================

Tier 2 Verification: Semantic & Layout AST Diffing.
Validates structural invariants, text preservation (Levenshtein distance),
viewport parity, font program preservation, and active threat disarmament.
"""

import os
import tempfile
from pathlib import Path
import pytest
import zipfile

from core_engine.pdf.cdr_engine import PdfCDREngine
from core_engine.ooxml.cdr_engine import OOXMLCDREngine
from core_engine.verification.fidelity import (
    PDFSemanticComparator,
    OOXMLSemanticComparator,
    compute_levenshtein_similarity,
)

BASELINE_DIR = Path(__file__).parent.parent / "clean_doc_baseline_test"


@pytest.fixture
def pdf_engine():
    return PdfCDREngine()


@pytest.fixture
def ooxml_engine():
    return OOXMLCDREngine()


def test_pdf_semantic_parity_bangalore_budget(pdf_engine):
    """Verify Bangalore Budget PDF: 118 pages, MediaBoxes, fonts, and text are 100% preserved."""
    pdf_path = BASELINE_DIR / "test 1 bangalore budget.pdf"
    if not pdf_path.exists():
        pytest.skip(f"Baseline file {pdf_path.name} not found")

    with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tmp:
        out_path = tmp.name

    try:
        report = pdf_engine.sanitize_with_report(str(pdf_path), out_path)
        assert len(report.threat_matches) == 0, "Benign budget document flagged false threats"

        diff = PDFSemanticComparator.compare(pdf_path, out_path)
        assert diff.page_count_parity is True
        assert diff.viewport_parity is True
        assert diff.details["san_pages"] == 118
        assert diff.text_similarity >= 0.999
        assert diff.font_preservation_ratio == 1.0
        assert diff.image_preservation_ratio == 1.0
    finally:
        if os.path.exists(out_path):
            os.remove(out_path)


def test_pdf_semantic_parity_invoice(pdf_engine):
    """Verify multi-page Invoice PDF: pages, viewports, and text are fully preserved."""
    pdf_path = BASELINE_DIR / "test 5 Invoice.pdf"
    if not pdf_path.exists():
        pytest.skip(f"Baseline file {pdf_path.name} not found")

    with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tmp:
        out_path = tmp.name

    try:
        report = pdf_engine.sanitize_with_report(str(pdf_path), out_path)
        diff = PDFSemanticComparator.compare(pdf_path, out_path)
        assert diff.page_count_parity is True
        assert diff.viewport_parity is True
        assert diff.details["san_pages"] == 3
        assert diff.text_similarity >= 0.99
    finally:
        if os.path.exists(out_path):
            os.remove(out_path)


def test_pdf_semantic_parity_embedded_fonts(pdf_engine):
    """Verify Finance Bill PDF with heavy embedded TrueType/Type1 font programs."""
    pdf_path = BASELINE_DIR / "Test 34 budget doc.pdf"
    if not pdf_path.exists():
        pytest.skip(f"Baseline file {pdf_path.name} not found")

    with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tmp:
        out_path = tmp.name

    try:
        report = pdf_engine.sanitize_with_report(str(pdf_path), out_path)
        diff = PDFSemanticComparator.compare(pdf_path, out_path)
        assert diff.page_count_parity is True
        assert diff.viewport_parity is True
        assert diff.font_preservation_ratio == 1.0
        assert diff.details["san_fonts"] == diff.details["orig_fonts"]
        assert diff.text_similarity >= 0.999
    finally:
        if os.path.exists(out_path):
            os.remove(out_path)


def test_docx_semantic_parity_clean_corpus(ooxml_engine):
    """Verify benign Word documents preserve 100% of paragraphs, tables, and text."""
    sample_files = ["test 20.docx", "test 38.docx", "test 41.docx", "test 43.docx"]
    for fname in sample_files:
        doc_path = BASELINE_DIR / fname
        if not doc_path.exists():
            continue

        with tempfile.NamedTemporaryFile(suffix=".docx", delete=False) as tmp:
            out_path = tmp.name

        try:
            report = ooxml_engine.sanitize_with_report(str(doc_path), out_path)
            diff = OOXMLSemanticComparator.compare_docx(doc_path, out_path)
            assert diff.structure_parity is True, f"Structure parity failed for {fname}"
            assert diff.text_similarity >= 0.999, f"Text corrupted in {fname}: {diff.text_similarity}"
        finally:
            if os.path.exists(out_path):
                os.remove(out_path)


def test_xlsx_semantic_parity_clean_corpus(ooxml_engine):
    """Verify Excel sheets and cell contents remain structurally identical."""
    sample_files = ["test 10 EMSI_JobChange_UK.xlsx", "test 24.xlsx", "test 26.xlsx"]
    for fname in sample_files:
        xlsx_path = BASELINE_DIR / fname
        if not xlsx_path.exists():
            continue

        with tempfile.NamedTemporaryFile(suffix=".xlsx", delete=False) as tmp:
            out_path = tmp.name

        try:
            ooxml_engine.sanitize(str(xlsx_path), out_path)
            diff = OOXMLSemanticComparator.compare_xlsx(xlsx_path, out_path)
            assert diff.structure_parity is True, f"Sheet count mismatch for {fname}"
            assert diff.content_parity is True, f"Cell content mismatch for {fname}"
        finally:
            if os.path.exists(out_path):
                os.remove(out_path)


def test_pptx_semantic_parity_clean_corpus(ooxml_engine):
    """Verify PowerPoint slides and shapes remain structurally identical."""
    sample_files = ["test 31.pptx", "test 52.pptx"]
    for fname in sample_files:
        pptx_path = BASELINE_DIR / fname
        if not pptx_path.exists():
            continue

        with tempfile.NamedTemporaryFile(suffix=".pptx", delete=False) as tmp:
            out_path = tmp.name

        try:
            ooxml_engine.sanitize(str(pptx_path), out_path)
            diff = OOXMLSemanticComparator.compare_pptx(pptx_path, out_path)
            assert diff.structure_parity is True, f"Slide count mismatch for {fname}"
            assert diff.content_parity is True, f"Shape count mismatch for {fname}"
            assert diff.text_similarity >= 0.99, f"Text mismatch for {fname}"
        finally:
            if os.path.exists(out_path):
                os.remove(out_path)


def test_adversarial_vba_macro_disarmament(ooxml_engine):
    """Verify macro-enabled document (.docm) has all executable code excised."""
    docm_path = BASELINE_DIR / "test 4 vba.docm"
    if not docm_path.exists():
        pytest.skip("VBA test document not found")

    with tempfile.NamedTemporaryFile(suffix=".docx", delete=False) as tmp:
        out_path = tmp.name

    try:
        report = ooxml_engine.sanitize_with_report(str(docm_path), out_path)
        assert len(report.threat_matches) > 0, "Failed to detect VBA project in docm"

        # Assert no VBA binary or macro parts survive reconstruction
        with zipfile.ZipFile(out_path, "r") as z:
            names = [n.lower() for n in z.namelist()]
            assert not any("vba" in n for n in names), "vbaProject.bin survived CDR pipeline"
    finally:
        if os.path.exists(out_path):
            os.remove(out_path)

