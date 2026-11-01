"""
tests/test_visual_fidelity.py
==============================

Tier 3 Verification: Automated Visual & Pixel Parity Evaluation.
Validates Structural Similarity Index Measure (SSIM >= 0.98),
Peak Signal-to-Noise Ratio (PSNR >= 35 dB), and embedded image bit-fidelity.
"""

import os
import tempfile
from pathlib import Path
import numpy as np
import pytest
import pikepdf

from core_engine.pdf.cdr_engine import PdfCDREngine
from core_engine.verification.fidelity import (
    compute_ssim,
    compute_psnr,
    PDFSemanticComparator,
)

BASELINE_DIR = Path(__file__).parent.parent / "clean_doc_baseline_test"


@pytest.fixture
def pdf_engine():
    return PdfCDREngine()


def test_ssim_psnr_mathematical_properties():
    """Verify SSIM and PSNR meet mathematical identity and sensitivity invariants."""
    # Identity test: SSIM == 1.0, PSNR == inf
    img_gray = np.random.randint(0, 255, (100, 100), dtype=np.uint8)
    assert compute_ssim(img_gray, img_gray) == 1.0
    assert np.isinf(compute_psnr(img_gray, img_gray))

    # Multi-channel RGB identity
    img_rgb = np.random.randint(0, 255, (100, 100, 3), dtype=np.uint8)
    assert compute_ssim(img_rgb, img_rgb) == 1.0
    assert np.isinf(compute_psnr(img_rgb, img_rgb))

    # Sensitivity: Minor perturbations must yield high SSIM (>0.95) and measurable PSNR (>35 dB)
    perturbed = np.clip(img_rgb.astype(int) + 2, 0, 255).astype(np.uint8)
    ssim_val = compute_ssim(img_rgb, perturbed)
    psnr_val = compute_psnr(img_rgb, perturbed)
    assert ssim_val > 0.99
    assert psnr_val > 40.0

    # Strong distortion must significantly degrade SSIM
    degraded = np.random.randint(0, 255, (100, 100, 3), dtype=np.uint8)
    assert compute_ssim(img_rgb, degraded) < 0.20


def test_pdf_embedded_image_bit_fidelity(pdf_engine):
    """
    Verify all embedded raster images in Bangalore Budget PDF maintain
    exact pixel-level visual fidelity (SSIM == 1.0, PSNR == inf).
    """
    pdf_path = BASELINE_DIR / "test 1 bangalore budget.pdf"
    if not pdf_path.exists():
        pytest.skip(f"Baseline file {pdf_path.name} not found")

    with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tmp:
        out_path = tmp.name

    try:
        pdf_engine.sanitize(str(pdf_path), out_path)
        report = PDFSemanticComparator.compare(pdf_path, out_path)

        assert report.image_preservation_ratio == 1.0
        assert report.details["san_images"] == 9
        assert report.image_fidelity_ssim == 1.0
        assert np.isinf(report.image_fidelity_psnr)
        assert report.passed_tier3 is True
    finally:
        if os.path.exists(out_path):
            os.remove(out_path)


def test_pdf_font_preservation_fidelity(pdf_engine):
    """
    Verify embedded font programs are preserved without truncation or zeroing out,
    preventing glyph rendering corruption (black squares / boxes).
    """
    pdf_path = BASELINE_DIR / "test 32.pdf"
    if not pdf_path.exists():
        pytest.skip(f"Baseline file {pdf_path.name} not found")

    with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tmp:
        out_path = tmp.name

    try:
        pdf_engine.sanitize(str(pdf_path), out_path)

        with pikepdf.open(out_path) as pdf_san:
            # Check font descriptors across all pages
            font_stream_count = 0
            for page in pdf_san.pages:
                res = page.get("/Resources", {})
                fonts = res.get("/Font", {})
                for f_name, font_obj in fonts.items():
                    f_desc = font_obj.get("/FontDescriptor", {})
                    for ff_key in ["/FontFile", "/FontFile2", "/FontFile3"]:
                        if ff_key in f_desc:
                            ff_stream = f_desc[ff_key]
                            # Stream must not be zeroed out
                            assert len(ff_stream.read_raw_bytes()) > 0
                            font_stream_count += 1

            assert font_stream_count > 0, "No font programs preserved in sanitized document"
    finally:
        if os.path.exists(out_path):
            os.remove(out_path)

