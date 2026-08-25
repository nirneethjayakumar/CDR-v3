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
from core_engine.ooxml.cdr_engine import OOXMLCDREngine, OOXMLScanReport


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
        from security import inspect_zip_archive
        inspect_zip_archive(path)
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
    except Exception:
        return None


def _classify_ole(path: str | Path) -> str:
    """Classifies OLE2 compound document into PPT, DOC, XLS, or OLE_COMPOUND."""
    try:
        from ole_engine import CFBReader
        raw = Path(path).read_bytes()
        reader = CFBReader(raw)
        names = {entry.name for entry in reader.dir_entries if entry.name}
        if any("PowerPoint" in n or "Current User" in n for n in names):
            return "PPT"
        if any("WordDocument" in n for n in names):
            return "DOC"
        if any("Workbook" in n or "Book" in n for n in names):
            return "XLS"
    except Exception:
        pass
    return "OLE_COMPOUND"


def detect_file_type(path: str | Path) -> dict[str, str | None]:
    """
    Determines the TRUE file type using magic bytes / container inspection.
    The filename extension is never trusted for security classification.
    """
    head = _read_head(path, 8)

    if head.startswith(PDF_MAGIC):
        return {"category": "PDF", "subtype": "PDF"}

    if head.startswith(OLE_MAGIC):
        return {"category": "OLE", "subtype": _classify_ole(path)}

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
URL_REGEX = re.compile(rb'https?://[a-zA-Z0-9\-\._~:/?#\[\]@!$&\'()*+,;=%]+')
IP_REGEX = re.compile(rb'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b')


def _is_valid_ipv4(ip_str: str) -> bool:
    """Validate genuine IPv4 address and exclude loopback/unspecified."""
    import ipaddress
    try:
        ip = ipaddress.IPv4Address(ip_str)
        return not (ip.is_loopback or ip.is_unspecified)
    except Exception:
        return False


def extract_iocs_from_bytes(data: bytes) -> tuple[set[str], set[str]]:
    urls, ips = set(), set()

    for m in URL_REGEX.findall(data):
        url = m.decode(errors="ignore")
        if len(url) > 8 and "." in url:
            urls.add(url)
            parsed = urlparse(url)
            if parsed.hostname and _is_valid_ipv4(parsed.hostname):
                ips.add(parsed.hostname)

    for m in IP_REGEX.findall(data):
        ip_str = m.decode()
        if _is_valid_ipv4(ip_str):
            ips.add(ip_str)

    return urls, ips


def extract_iocs_from_ooxml_zip(path: str | Path) -> tuple[set[str], set[str]]:
    """Extract IOCs safely from OOXML relationship and text parts instead of binary noise."""
    urls, ips = set(), set()
    try:
        with zipfile.ZipFile(path, "r") as z:
            for info in z.infolist():
                if info.is_dir() or info.file_size > 5 * 1024 * 1024:
                    continue
                if info.filename.endswith(".rels") or info.filename.endswith(".xml"):
                    try:
                        content = z.read(info.filename)
                        u, i = extract_iocs_from_bytes(content)
                        urls.update(u)
                        ips.update(i)
                    except Exception:
                        pass
    except Exception:
        pass
    return urls, ips


def extract_domains(urls: set[str]) -> set[str]:
    return {urlparse(u).hostname for u in urls if urlparse(u).hostname and "." in urlparse(u).hostname}


def classify_ioc(ioc_value: str, location: str) -> tuple[str, str, str]:
    """Determine Context, Risk, and Decision for an IOC based on value and location."""
    val_lower = ioc_value.lower()
    
    # 1. Structural / Metadata indicators
    known_namespaces = [
        'w3.org', 'ns.adobe.com', 'purl.org', 'aiim.org', 
        'schemas.openxmlformats.org', 'schemas.microsoft.com', 'xml.org'
    ]
    if any(ns in val_lower for ns in known_namespaces):
        return "Metadata/Structural Namespace", "Informational", "Preserved"
    
    # 2. Actionable external resources
    if location not in ["PDF Binary", "OOXML Binary", "Binary Extraction", "OOXML Relationship"]:
        return f"Actionable Resource ({location})", "Medium", "Removed"
        
    # 3. Default Regex Extraction
    return "Regex Extraction", "Low", "Observed"


# ================= REPORT =================
class CDRReport:
    def __init__(self, scan_id: int, db):
        self.scan_id = scan_id
        self.db = db
        self.total_score = 0
        self.group_id = str(uuid.uuid4())

    def observe_ioc(self, item: str, location: str, reason: str):
        context, risk, decision = classify_ioc(str(reason), location)
        
        s = 0
        if risk == "Medium":
            s = 10
        elif risk == "High" or risk == "Critical":
            s = 50
            
        if decision not in ("Preserved", "Observed", "Informational"):
            self.total_score += s

        self.db.execute("""
            INSERT INTO detections
            (scan_id, item, location, reason, score, action, category, severity, group_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (self.scan_id, item, location, str(reason), s, decision, context, risk, self.group_id))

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


def _sanitize_acro_fields(fields, report: CDRReport):
    """Recursively sanitize interactive AcroForm field dictionaries and strip embedded scripts."""
    for field in fields:
        if Name.AA in field:
            report.removed("FieldAction", "AcroFormField", "Removed /AA field action")
            del field[Name.AA]
        if Name.A in field:
            report.removed("FieldAction", "AcroFormField", "Removed /A field action")
            del field[Name.A]
        if Name.JS in field:
            report.removed("FieldJS", "AcroFormField", "Removed /JS field script")
            del field[Name.JS]
        if Name.JavaScript in field:
            report.removed("FieldJS", "AcroFormField", "Removed /JavaScript field script")
            del field[Name.JavaScript]
        if Name.RichText in field:
            report.removed("RichText", "AcroFormField", "Removed /RichText field markup")
            del field[Name.RichText]
        if Name.Kids in field:
            _sanitize_acro_fields(field[Name.Kids], report)


# ================= SANITIZER =================
def sanitize_pdf(
    input_pdf: str,
    user_id: int = 1,
    output_pdf: str | None = None,
    original_filename: str | None = None,
    existing_scan_id: int | None = None,
) -> str | None:
    """
    Sanitize a PDF document and record forensic evidence to the database under user_id.
    """
    db = get_db()

    sha256 = compute_sha256(input_pdf)
    if existing_scan_id is None:
        existing = db.execute(
            "SELECT output_path FROM scans WHERE user_id=? AND sha256=? AND status='COMPLETED'",
            (user_id, sha256),
        ).fetchone()
        if existing and existing["output_path"]:
            return existing["output_path"]

    detected = detect_file_type(input_pdf)
    orig_name = original_filename or Path(input_pdf).name

    if output_pdf is None:
        sanitized_dir = get_user_sanitized_dir(user_id)
        output_pdf = str(sanitized_dir / f"{uuid.uuid4()}_{Path(orig_name).stem}_SANITIZED.pdf")

    os.makedirs(Path(output_pdf).parent, exist_ok=True)

    if existing_scan_id is not None:
        scan_id = existing_scan_id
        db.execute("""
            UPDATE scans
            SET sanitized_filename=?, output_path=?, sha256=?, detected_type=?, detected_subtype=?
            WHERE id=?
        """, (
            Path(output_pdf).name,
            output_pdf,
            sha256,
            detected["category"],
            detected["subtype"],
            scan_id,
        ))
    else:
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
        report.observe_ioc("External URL", "PDF Binary", defang_url(url))

    for ip in ips:
        report.observe_ioc("External IP", "PDF Binary", ip)

    for d in domains:
        report.observe_ioc("Domain", "PDF Binary", d)

    # ================= DECLARATIVE PDF NEUTRALIZATION =================
    from core_engine.pdf.cdr_engine import PdfCDREngine
    engine = PdfCDREngine()
    engine.sanitize(input_pdf, output_pdf)



    try:
        final_risk = risk(report.total_score)

        db.execute("""
            UPDATE scans
            SET total_score=?, risk_level=?
            WHERE id=?
        """, (report.total_score, final_risk, scan_id))

        db.commit()
        return output_pdf
    finally:
        db.close()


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

