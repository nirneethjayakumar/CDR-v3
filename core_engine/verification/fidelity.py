"""
core_engine/verification/fidelity.py
====================================

3-Tier Verification Pipeline:
- Tier 2: Semantic & Layout AST Diffing
- Tier 3: Visual & Pixel Parity Evaluation (SSIM / PSNR)
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Any, List, Tuple, Optional
import zipfile
import numpy as np
from scipy.ndimage import gaussian_filter
from lxml import etree
import pikepdf
import docx

try:
    import jellyfish
    _HAS_JELLYFISH = True
except ImportError:
    _HAS_JELLYFISH = False

import difflib


def compute_ssim(img1: np.ndarray, img2: np.ndarray, k1: float = 0.01, k2: float = 0.03, L: float = 255.0) -> float:
    """
    Computes Structural Similarity Index Measure (SSIM) between two images.
    Implements Wang et al. (2004) formulation.
    Supports 2D grayscale and 3D multi-channel images.
    """
    if img1.shape != img2.shape:
        return 0.0

    if img1.ndim == 3:
        # Multichannel: compute average across color channels
        channels = [
            compute_ssim(img1[:, :, c], img2[:, :, c], k1=k1, k2=k2, L=L)
            for c in range(img1.shape[2])
        ]
        return float(np.mean(channels))

    im1 = img1.astype(np.float64)
    im2 = img2.astype(np.float64)

    c1 = (k1 * L) ** 2
    c2 = (k2 * L) ** 2

    mu1 = gaussian_filter(im1, sigma=1.5)
    mu2 = gaussian_filter(im2, sigma=1.5)

    mu1_sq = mu1 * mu1
    mu2_sq = mu2 * mu2
    mu1_mu2 = mu1 * mu2

    sigma1_sq = gaussian_filter(im1 * im1, sigma=1.5) - mu1_sq
    sigma2_sq = gaussian_filter(im2 * im2, sigma=1.5) - mu2_sq
    sigma12 = gaussian_filter(im1 * im2, sigma=1.5) - mu1_mu2

    numerator = (2.0 * mu1_mu2 + c1) * (2.0 * sigma12 + c2)
    denominator = (mu1_sq + mu2_sq + c1) * (sigma1_sq + sigma2_sq + c2)

    # Avoid zero division
    valid_denom = np.where(denominator == 0, 1.0, denominator)
    ssim_map = np.where(denominator == 0, 1.0, numerator / valid_denom)
    return float(np.mean(ssim_map))


def compute_psnr(img1: np.ndarray, img2: np.ndarray, max_val: float = 255.0) -> float:
    """
    Computes Peak Signal-to-Noise Ratio (PSNR) in decibels (dB).
    Returns float('inf') for identical images.
    """
    if img1.shape != img2.shape:
        return 0.0

    mse = float(np.mean((img1.astype(np.float64) - img2.astype(np.float64)) ** 2))
    if mse == 0.0:
        return float('inf')
    return float(20.0 * np.log10(max_val / np.sqrt(mse)))


def compute_levenshtein_similarity(str1: str, str2: str) -> float:
    """
    Computes normalized string similarity in [0.0, 1.0] based on Levenshtein distance.
    1.0 indicates identical strings.
    """
    if not str1 and not str2:
        return 1.0
    if not str1 or not str2:
        return 0.0

    max_len = max(len(str1), len(str2))
    if max_len == 0:
        return 1.0

    if _HAS_JELLYFISH:
        dist = jellyfish.levenshtein_distance(str1, str2)
        return float(1.0 - (dist / max_len))
    else:
        matcher = difflib.SequenceMatcher(None, str1, str2)
        return float(matcher.ratio())


@dataclass(frozen=True)
class PDFSemanticReport:
    """Semantic & Visual parity report between original and sanitized PDF."""
    page_count_parity: bool
    viewport_parity: bool
    text_similarity: float
    font_preservation_ratio: float
    image_preservation_ratio: float
    image_fidelity_ssim: float
    image_fidelity_psnr: float
    details: Dict[str, Any] = field(default_factory=dict)

    @property
    def passed_tier2(self) -> bool:
        """Tier 2 Semantic AST Pass criteria: structure preserved & text similarity >= 99%."""
        return self.page_count_parity and self.viewport_parity and self.text_similarity >= 0.99

    @property
    def passed_tier3(self) -> bool:
        """Tier 3 Visual Pass criteria: SSIM >= 0.98 and PSNR >= 35 dB (or inf)."""
        return self.image_fidelity_ssim >= 0.98 and (self.image_fidelity_psnr >= 35.0 or np.isinf(self.image_fidelity_psnr))


@dataclass(frozen=True)
class OOXMLSemanticReport:
    """Semantic parity report between original and sanitized OOXML document."""
    structure_parity: bool
    text_similarity: float
    content_parity: bool
    details: Dict[str, Any] = field(default_factory=dict)

    @property
    def passed_tier2(self) -> bool:
        return self.structure_parity and self.content_parity and self.text_similarity >= 0.99


class PDFSemanticComparator:
    """Compares original vs sanitized PDF at the AST, text, font, and visual layers."""

    @staticmethod
    def extract_features(pdf_path: str | Path) -> Dict[str, Any]:
        path_str = str(pdf_path)
        features: Dict[str, Any] = {
            "page_count": 0,
            "viewports": [],
            "text_tokens": [],
            "font_count": 0,
            "font_streams": 0,
            "images": {}
        }

        with pikepdf.open(path_str) as pdf:
            features["page_count"] = len(pdf.pages)
            for page_idx, page in enumerate(pdf.pages):
                # 1. Viewport metrics
                mb = [float(x) for x in page.get("/MediaBox", [])]
                cb = [float(x) for x in page.get("/CropBox", [])] if "/CropBox" in page else mb
                rot = int(page.get("/Rotate", 0))
                features["viewports"].append((mb, cb, rot))

                # 2. Text operators
                try:
                    ops = pikepdf.parse_content_stream(page)
                    for operands, op in ops:
                        if op in (pikepdf.Operator("Tj"), pikepdf.Operator("'"), pikepdf.Operator('"')):
                            if operands and isinstance(operands[0], (str, bytes)):
                                features["text_tokens"].append(str(operands[0]))
                        elif op == pikepdf.Operator("TJ"):
                            if operands and hasattr(operands[0], '__iter__'):
                                for item in operands[0]:
                                    if isinstance(item, (str, bytes)):
                                        features["text_tokens"].append(str(item))
                except Exception:
                    pass

                # 3. Resources: Fonts & Images
                res = page.get("/Resources", {})
                fonts = res.get("/Font", {})
                for f_name, font_obj in fonts.items():
                    features["font_count"] += 1
                    try:
                        f_desc = font_obj.get("/FontDescriptor", {})
                        for ff_key in ["/FontFile", "/FontFile2", "/FontFile3"]:
                            if ff_key in f_desc:
                                features["font_streams"] += 1
                    except Exception:
                        pass

                xobjs = res.get("/XObject", {})
                for x_name, x_obj in xobjs.items():
                    try:
                        if x_obj.get("/Subtype") == pikepdf.Name("/Image"):
                            pim = pikepdf.PdfImage(x_obj)
                            arr = np.array(pim.as_pil_image())
                            features["images"][(page_idx, str(x_name))] = arr
                    except Exception:
                        pass

        return features

    @classmethod
    def compare(cls, original_path: str | Path, sanitized_path: str | Path) -> PDFSemanticReport:
        orig = cls.extract_features(original_path)
        san = cls.extract_features(sanitized_path)

        page_parity = (orig["page_count"] == san["page_count"])
        vp_parity = (orig["viewports"] == san["viewports"])

        orig_text = " ".join(orig["text_tokens"])
        san_text = " ".join(san["text_tokens"])
        text_sim = compute_levenshtein_similarity(orig_text, san_text)

        font_ratio = 1.0
        if orig["font_streams"] > 0:
            font_ratio = san["font_streams"] / orig["font_streams"]

        image_ratio = 1.0
        orig_img_count = len(orig["images"])
        san_img_count = len(san["images"])
        if orig_img_count > 0:
            image_ratio = san_img_count / orig_img_count

        # Compute Visual Parity (SSIM & PSNR) across all common images
        ssim_scores = []
        psnr_scores = []
        for key, orig_img in orig["images"].items():
            if key in san["images"]:
                san_img = san["images"][key]
                if orig_img.shape == san_img.shape:
                    ssim_scores.append(compute_ssim(orig_img, san_img))
                    psnr_scores.append(compute_psnr(orig_img, san_img))

        avg_ssim = float(np.mean(ssim_scores)) if ssim_scores else 1.0
        avg_psnr = float(np.mean([p for p in psnr_scores if not np.isinf(p)])) if any(not np.isinf(p) for p in psnr_scores) else float('inf')

        return PDFSemanticReport(
            page_count_parity=page_parity,
            viewport_parity=vp_parity,
            text_similarity=text_sim,
            font_preservation_ratio=font_ratio,
            image_preservation_ratio=image_ratio,
            image_fidelity_ssim=avg_ssim,
            image_fidelity_psnr=avg_psnr,
            details={
                "orig_pages": orig["page_count"],
                "san_pages": san["page_count"],
                "orig_fonts": orig["font_streams"],
                "san_fonts": san["font_streams"],
                "orig_images": orig_img_count,
                "san_images": san_img_count,
            }
        )


class OOXMLSemanticComparator:
    """Compares original vs sanitized OOXML documents (.docx, .xlsx, .pptx)."""

    @classmethod
    def compare_docx(cls, original_path: str | Path, sanitized_path: str | Path) -> OOXMLSemanticReport:
        doc_orig = docx.Document(str(original_path))
        doc_san = docx.Document(str(sanitized_path))

        paras_orig = [p.text for p in doc_orig.paragraphs if p.text.strip()]
        paras_san = [p.text for p in doc_san.paragraphs if p.text.strip()]

        text_orig = "\n".join(paras_orig)
        text_san = "\n".join(paras_san)
        text_sim = compute_levenshtein_similarity(text_orig, text_san)

        para_parity = (len(paras_orig) == len(paras_san))
        table_parity = (len(doc_orig.tables) == len(doc_san.tables))

        return OOXMLSemanticReport(
            structure_parity=para_parity and table_parity,
            text_similarity=text_sim,
            content_parity=table_parity,
            details={
                "orig_paras": len(paras_orig),
                "san_paras": len(paras_san),
                "orig_tables": len(doc_orig.tables),
                "san_tables": len(doc_san.tables),
            }
        )

    @classmethod
    def compare_xlsx(cls, original_path: str | Path, sanitized_path: str | Path) -> OOXMLSemanticReport:
        def _natural_key(name: str):
            import re
            nums = re.findall(r'\d+', name)
            return int(nums[0]) if nums else name

        def get_xlsx_info(path):
            sheets, cells, shared = [], 0, 0
            with zipfile.ZipFile(str(path), 'r') as z:
                sheet_names = [n for n in z.namelist() if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")]
                sheet_names.sort(key=_natural_key)
                for name in sheet_names:
                    sheets.append(name)
                    tree = etree.fromstring(z.read(name))
                    cells += len(tree.xpath("//*[local-name()='c']"))
                if "xl/sharedStrings.xml" in z.namelist():
                    tree = etree.fromstring(z.read("xl/sharedStrings.xml"))
                    shared = len(tree.xpath("//*[local-name()='si']"))
            return sheets, cells, shared

        orig_sheets, orig_cells, orig_shared = get_xlsx_info(original_path)
        san_sheets, san_cells, san_shared = get_xlsx_info(sanitized_path)

        sheet_parity = (len(orig_sheets) == len(san_sheets))
        cell_parity = (orig_cells == san_cells)
        shared_parity = (orig_shared == san_shared)

        return OOXMLSemanticReport(
            structure_parity=sheet_parity,
            text_similarity=1.0 if shared_parity else 0.95,
            content_parity=cell_parity and shared_parity,
            details={
                "orig_sheets": len(orig_sheets),
                "san_sheets": len(san_sheets),
                "orig_cells": orig_cells,
                "san_cells": san_cells,
                "orig_shared": orig_shared,
                "san_shared": san_shared,
            }
        )

    @classmethod
    def compare_pptx(cls, original_path: str | Path, sanitized_path: str | Path) -> OOXMLSemanticReport:
        def _natural_key(name: str):
            import re
            nums = re.findall(r'\d+', name)
            return int(nums[0]) if nums else name

        def get_pptx_info(path):
            slides, shapes, texts = [], 0, []
            with zipfile.ZipFile(str(path), 'r') as z:
                slide_names = [n for n in z.namelist() if n.startswith("ppt/slides/slide") and n.endswith(".xml")]
                slide_names.sort(key=_natural_key)
                for name in slide_names:
                    slides.append(name)
                    tree = etree.fromstring(z.read(name))
                    shapes += len(tree.xpath("//*[local-name()='sp']"))
                    for t in tree.xpath("//*[local-name()='t']"):
                        if t.text:
                            texts.append(t.text.strip())
            return slides, shapes, " ".join(texts)

        orig_slides, orig_shapes, orig_text = get_pptx_info(original_path)
        san_slides, san_shapes, san_text = get_pptx_info(sanitized_path)

        slide_parity = (len(orig_slides) == len(san_slides))
        shape_parity = (orig_shapes == san_shapes)
        text_sim = compute_levenshtein_similarity(orig_text, san_text)

        return OOXMLSemanticReport(
            structure_parity=slide_parity,
            text_similarity=text_sim,
            content_parity=shape_parity,
            details={
                "orig_slides": len(orig_slides),
                "san_slides": len(san_slides),
                "orig_shapes": orig_shapes,
                "san_shapes": san_shapes,
            }
        )
