"""
core_engine.verification
========================

Automated Verification Pipeline for Semantic AST Diffing (Tier 2)
and Visual / Render Fidelity Assessment (Tier 3).
"""

from .fidelity import (
    compute_ssim,
    compute_psnr,
    compute_levenshtein_similarity,
    PDFSemanticReport,
    OOXMLSemanticReport,
    PDFSemanticComparator,
    OOXMLSemanticComparator,
)

__all__ = [
    "compute_ssim",
    "compute_psnr",
    "compute_levenshtein_similarity",
    "PDFSemanticReport",
    "OOXMLSemanticReport",
    "PDFSemanticComparator",
    "OOXMLSemanticComparator",
]

