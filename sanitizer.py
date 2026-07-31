"""
sanitizer.py — Core PDF and OOXML Document Sanitization Engine.

Performs deep structural threat disarming and reconstruction.
Preserves all pikepdf PDF neutralization and OOXML package graph sanitization while
supporting user isolation and per-user workspace paths.
"""

from __future__ import annotations

import hashlib
import os
import re
import uuid
import zipfile
from pathlib import Path
from urllib.parse import urlparse
from pikepdf import Pdf, Name

from db import get_db
from workspace import get_user_sanitized_dir
from ooxml_engine.cdr_engine import OOXMLCDREngine, OOXMLScanReport


# ================= HASH =================
def compute_sha256(file_path: str | Path) -> str:
    """Compute SHA-256 digest of on-disk file for integrity and deduplication."""
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


# ================= FILE TYPE DETECTION (MAGIC BYTES) =================
PDF_MAGIC = b"%PDF-"
ZIP_MAGIC = b"PK\x03\x04"
ZIP_EMPTY_MAGIC = b"PK\x05\x06"
ZIP_SPANNED_MAGIC = b"PK\x07\x08"
OLE_MAGIC = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"


def _read_head(path: str | Path, n: int = 8) -> bytes:
    with open(path, "rb") as f:
        return f.read(n)


def _classify_ooxml_zip(path: str | Path) -> str | None:
    """
    Confirms a ZIP-signature file is a genuine OOXML package (not generic ZIP).
    Returns "DOCX", "PPTX", "XLSX", "OOXML_UNKNOWN", or None.
    """
    try:
        with zipfile.ZipFile(path, "r") as z:
            names = set(z.namelist())
            if "[Content_Types].xml" not in names:
                return None

            if any(n.startswith("word/") for n in names):
                return "DOCX"
            if any(n.startswith("ppt/") for n in names):
                return "PPTX"
            if any(n.startswith("xl/") for n in names):
                return "XLSX"

            return "OOXML_UNKNOWN"
    except zipfile.BadZipFile:
        return None


def detect_file_type(path: str | Path) -> dict[str, str | None]:
    """
    Determines the TRUE file type using magic bytes / container inspection.
    The filename extension is never trusted for security classification.
    """
    head = _read_head(path, 8)

    if head.startswith(PDF_MAGIC):
        return {"category": "PDF", "subtype": "PDF"}

    if head.startswith(OLE_MAGIC):
        return {"category": "OLE", "subtype": "OLE_COMPOUND"}

    if head.startswith(ZIP_MAGIC) or head.startswith(ZIP_EMPTY_MAGIC) or head.startswith(ZIP_SPANNED_MAGIC):
        subtype = _classify_ooxml_zip(path)
        if subtype:
            return {"category": "OOXML", "subtype": subtype}
        return {"category": "ZIP_NON_OOXML", "subtype": None}

    return {"category": "UNKNOWN", "subtype": None}


# ================= SCORING =================
def score(item: str) -> int:
    s = item.lower()
    if "javascript" in s: return 90
    if "launch" in s: return 90
    if "openaction" in s: return 85
    if "embedded" in s: return 80
    if "action" in s: return 70
    if "uri" in s or "link" in s: return 40
    if "annot" in s: return 30
    if "metadata" in s: return 20
    return 10


def risk(score_val: int) -> str:
    if score_val >= 70: return "HIGH"
    if score_val >= 30: return "MEDIUM"
    return "LOW"


# ================= URL DEFANG =================
def defang_url(url: str) -> str:
    """Defang URLs by replacing '.' with '[.]' and ':' with '[:]'"""
    if not url:
        return url
    url = url.replace(".", "[.]")
    url = url.replace(":", "[:]")
    return url


# ================= IOC EXTRACTION =================
URL_REGEX = re.compile(rb'https?://[^\s<>()"]+')
IP_REGEX = re.compile(rb'\b(?:\d{1,3}\.){3}\d{1,3}\b')


def extract_iocs_from_bytes(data: bytes) -> tuple[set[str], set[str]]:
    urls, ips = set(), set()

    for m in URL_REGEX.findall(data):
        url = m.decode(errors="ignore")
        urls.add(url)
        parsed = urlparse(url)
        if parsed.hostname and IP_REGEX.match(parsed.hostname.encode()):
            ips.add(parsed.hostname)

    for m in IP_REGEX.findall(data):
        ips.add(m.decode())

    return urls, ips


def extract_domains(urls: set[str]) -> set[str]:
    return {urlparse(u).hostname for u in urls if urlparse(u).hostname}


# ================= REPORT =================
class CDRReport:
    def __init__(self, scan_id: int, db):
        self.scan_id = scan_id
        self.db = db
        self.total_score = 0
        self.group_id = str(uuid.uuid4())

    def found(self, item: str, location: str, reason: str):
        s = score(item)
        self.total_score += s
        self.db.execute("""
            INSERT INTO detections
            (scan_id, item, location, reason, score, action, group_id)
            VALUES (?, ?, ?, ?, ?, 'FOUND', ?)
        """, (self.scan_id, item, location, str(reason), s, self.group_id))

    def removed(self, item: str, location: str, reason: str):
        self.db.execute("""
            INSERT INTO detections
            (scan_id, item, location, reason, score, action, group_id)
            VALUES (?, ?, ?, ?, 0, 'REMOVED', ?)
        """, (self.scan_id, item, location, str(reason), self.group_id))


# ================= SANITIZER =================
def sanitize_pdf(
    input_pdf: str,
    user_id: int = 1,
    output_pdf: str | None = None,
    original_filename: str | None = None,
) -> str | None:
    """
    Sanitize a PDF document and record forensic evidence to the database under user_id.
    """
    db = get_db()

    sha256 = compute_sha256(input_pdf)
    existing = db.execute(
        "SELECT output_path FROM scans WHERE user_id=? AND sha256=?",
        (user_id, sha256),
    ).fetchone()
    if existing:
        return existing["output_path"]

    detected = detect_file_type(input_pdf)
    orig_name = original_filename or Path(input_pdf).name

    if output_pdf is None:
        sanitized_dir = get_user_sanitized_dir(user_id)
        output_pdf = str(sanitized_dir / f"{uuid.uuid4()}_{Path(orig_name).stem}_SANITIZED.pdf")

    os.makedirs(Path(output_pdf).parent, exist_ok=True)

    cur = db.execute("""
        INSERT INTO scans
        (user_id, original_filename, sanitized_filename, input_path,
         output_path, total_score, sha256, risk_level,
         detected_type, detected_subtype)
        VALUES (?, ?, ?, ?, ?, 0, ?, 'PENDING', ?, ?)
    """, (
        user_id,
        orig_name,
        Path(output_pdf).name,
        input_pdf,
        output_pdf,
        sha256,
        detected["category"],
        detected["subtype"],
    ))

    scan_id = cur.lastrowid
    report = CDRReport(scan_id, db)

    # ================= IOC SCAN =================
    raw_bytes = Path(input_pdf).read_bytes()
    urls, ips = extract_iocs_from_bytes(raw_bytes)
    domains = extract_domains(urls)

    for url in urls:
        report.found("External URL", "PDF Binary", defang_url(url))

    for ip in ips:
        report.found("External IP", "PDF Binary", ip)

    for d in domains:
        report.found("Domain", "PDF Binary", d)

    # ================= HARD PDF NEUTRALIZATION =================
    with Pdf.open(input_pdf) as pdf:
        root = pdf.Root

        if Name.OpenAction in root:
            report.removed("OpenAction", "Catalog", "Removed")
            del root[Name.OpenAction]

        if Name.Metadata in root:
            report.removed("Metadata", "Catalog", "Removed")
            del root[Name.Metadata]

        if Name.Outlines in root:
            report.removed("Outlines", "Catalog", "Removed bookmarks")
            del root[Name.Outlines]

        if Name.Names in root:
            names_dict = root[Name.Names]

            if Name.JavaScript in names_dict:
                report.removed("JavaScript", "Catalog", "Removed JS tree")
                del names_dict[Name.JavaScript]

            if Name.EmbeddedFiles in names_dict:
                report.removed("EmbeddedFile", "Catalog", "Removed /Names/EmbeddedFiles tree")
                del names_dict[Name.EmbeddedFiles]

        for i, page in enumerate(pdf.pages):
            pid = f"Page {i}"

            if Name.AA in page:
                report.removed("PageAction", pid, "Removed")
                del page[Name.AA]

            if Name.OpenAction in page:
                report.removed("PageOpenAction", pid, "Removed")
                del page[Name.OpenAction]

            if Name.Annots in page:
                new_annots = []

                for annot in page[Name.Annots]:
                    if Name.A in annot:
                        report.removed("Action", pid, "Removed")
                        del annot[Name.A]

                    if Name.URI in annot:
                        report.removed("URI", pid, "Removed direct URI")
                        del annot[Name.URI]

                    if Name.Dest in annot:
                        report.removed("Destination", pid, "Removed")
                        del annot[Name.Dest]

                    if Name.JS in annot:
                        report.removed("JavaScript", pid, "Removed")
                        del annot[Name.JS]

                    if Name.RichMediaContent in annot:
                        report.removed("RichMedia", pid, "Removed")
                        del annot[Name.RichMediaContent]

                    if annot.get(Name.Subtype) == Name.Link:
                        report.removed("Link", pid, "Dropped")
                        continue

                    if annot.get(Name.Subtype) == Name.FileAttachment:
                        report.removed("FileAttachment", pid, "Dropped file attachment annotation")
                        continue

                    new_annots.append(annot)

                if new_annots:
                    page[Name.Annots] = new_annots
                else:
                    del page[Name.Annots]

        pdf.save(output_pdf, linearize=True, compress_streams=True)

    final_risk = risk(report.total_score)

    db.execute("""
        UPDATE scans
        SET total_score=?, risk_level=?
        WHERE id=?
    """, (report.total_score, final_risk, scan_id))

    db.commit()
    return output_pdf


# ================= OOXML SANITIZER =================
def sanitize_ppt_ooxml_with_report(
    input_path: str,
    output_path: str | None = None,
    user_id: int = 1,
) -> OOXMLScanReport:
    """
    Sanitize an OOXML package (docx/pptx/xlsx) using the dependency-aware CDR engine
    and return an OOXMLScanReport containing the execution plan and threat matches.
    """
    input_file = Path(input_path)
    if output_path is None:
        sanitized_dir = get_user_sanitized_dir(user_id)
        output_path = str(sanitized_dir / f"{uuid.uuid4()}_{input_file.stem}_SANITIZED{input_file.suffix}")

    os.makedirs(Path(output_path).parent, exist_ok=True)
    return OOXMLCDREngine().sanitize_with_report(str(input_file), output_path)


def sanitize_ppt_ooxml(input_path: str, output_path: str | None = None, user_id: int = 1) -> str:
    """
    Sanitize an OOXML package (docx/pptx/xlsx) and return output path.
    """
    report = sanitize_ppt_ooxml_with_report(input_path=input_path, output_path=output_path, user_id=user_id)
    return report.output_path

