import os, uuid, hashlib, re, zipfile
from pathlib import Path
from urllib.parse import urlparse
from pikepdf import Pdf, Name
from db import get_db, init_db

from ooxml_engine.cdr_engine import OOXMLCDREngine

# ================= CONFIG =================
DRIVE_ROOT = "C:/CDR_Output"
UPLOAD_DIR = os.path.join(DRIVE_ROOT, "uploads")
OUTPUT_DIR = os.path.join(DRIVE_ROOT, "sanitized")
DB_PATH = os.path.join(DRIVE_ROOT, "db", "cdr.db")

os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(OUTPUT_DIR, exist_ok=True)
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

init_db(DB_PATH)

# ================= HASH =================
def compute_sha256(file_path):
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()

# ================= FILE TYPE DETECTION (MAGIC BYTES) =================
# This replaces filename-extension trust. A file is identified by its actual
# byte signature / container structure, never by what it is named.
#
#   invoice.pdf.exe  -> renamed to invoice.pdf -> head bytes are "MZ", not
#                        "%PDF-" -> rejected before it ever reaches pikepdf.
#   malware.zip renamed to report.docx -> valid ZIP magic, but no
#                        [Content_Types].xml / word|ppt|xl part -> rejected
#                        as ZIP_NON_OOXML instead of being silently extracted
#                        and processed as a trusted Office file.

PDF_MAGIC = b"%PDF-"
ZIP_MAGIC = b"PK\x03\x04"
ZIP_EMPTY_MAGIC = b"PK\x05\x06"          # empty archive
ZIP_SPANNED_MAGIC = b"PK\x07\x08"        # spanned archive
OLE_MAGIC = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"   # legacy .doc/.xls/.ppt


def _read_head(path, n=8):
    with open(path, "rb") as f:
        return f.read(n)


def _classify_ooxml_zip(path):
    """
    Confirms a ZIP-signature file is a genuine OOXML package (not just any
    ZIP, e.g. a renamed generic archive), and identifies which Office format
    it actually is by inspecting the *internal part names*, not the filename.

    Returns one of: "DOCX", "PPTX", "XLSX", "OOXML_UNKNOWN", or None
    (None = valid ZIP, but not an OOXML package at all).
    """
    try:
        with zipfile.ZipFile(path, "r") as z:
            names = set(z.namelist())

            if "[Content_Types].xml" not in names:
                return None  # a ZIP, but not an OOXML container

            if any(n.startswith("word/") for n in names):
                return "DOCX"
            if any(n.startswith("ppt/") for n in names):
                return "PPTX"
            if any(n.startswith("xl/") for n in names):
                return "XLSX"

            return "OOXML_UNKNOWN"
    except zipfile.BadZipFile:
        return None


def detect_file_type(path):
    """
    Determines the TRUE file type using magic bytes / container inspection.
    The filename/extension is never consulted here.

    Returns:
        {
          "category": "PDF" | "OOXML" | "OLE" | "ZIP_NON_OOXML" | "UNKNOWN",
          "subtype":  e.g. "DOCX" / "PPTX" / "XLSX" / "PDF" / "OLE_COMPOUND" / None
        }
    """
    head = _read_head(path, 8)

    # ---- PDF ----
    # Strict: header must be at byte 0. The PDF spec technically tolerates
    # up to ~1024 bytes of leading junk before "%PDF-", but relaxing this
    # would defeat the exact polyglot/prepended-payload attack this check
    # exists to catch, so we do not scan ahead for it.
    if head.startswith(PDF_MAGIC):
        return {"category": "PDF", "subtype": "PDF"}

    # ---- Legacy OLE compound file (old-format .doc/.xls/.ppt) ----
    if head.startswith(OLE_MAGIC):
        return {"category": "OLE", "subtype": "OLE_COMPOUND"}

    # ---- ZIP-based container: could be OOXML, or a disguised/generic ZIP ----
    if head.startswith(ZIP_MAGIC) or head.startswith(ZIP_EMPTY_MAGIC) or head.startswith(ZIP_SPANNED_MAGIC):
        subtype = _classify_ooxml_zip(path)
        if subtype:
            return {"category": "OOXML", "subtype": subtype}
        return {"category": "ZIP_NON_OOXML", "subtype": None}

    return {"category": "UNKNOWN", "subtype": None}


# ================= SCORING =================
def score(item):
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

def risk(score):
    if score >= 70: return "HIGH"
    if score >= 30: return "MEDIUM"
    return "LOW"

# ================= URL DEFANG =================
def defang_url(url: str) -> str:
    """
    Defang URLs by replacing '.' with '[.]' and ':' with '[:]'
    """
    if not url:
        return url
    url = url.replace(".", "[.]")
    url = url.replace(":", "[:]")
    return url

# ================= IOC EXTRACTION =================
URL_REGEX = re.compile(rb'https?://[^\s<>()"]+')
IP_REGEX = re.compile(rb'\b(?:\d{1,3}\.){3}\d{1,3}\b')

def extract_iocs_from_bytes(data: bytes):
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

def extract_domains(urls):
    return {urlparse(u).hostname for u in urls if urlparse(u).hostname}

# ================= REPORT =================
class CDRReport:
    def __init__(self, scan_id, db):
        self.scan_id = scan_id
        self.db = db
        self.total_score = 0
        self.group_id = str(uuid.uuid4())

    def found(self, item, location, reason):
        s = score(item)
        self.total_score += s
        self.db.execute("""
            INSERT INTO detections
            (scan_id, item, location, reason, score, action, group_id)
            VALUES (?, ?, ?, ?, ?, 'FOUND', ?)
        """, (self.scan_id, item, location, str(reason), s, self.group_id))

    def removed(self, item, location, reason):
        self.db.execute("""
            INSERT INTO detections
            (scan_id, item, location, reason, score, action, group_id)
            VALUES (?, ?, ?, ?, 0, 'REMOVED', ?)
        """, (self.scan_id, item, location, str(reason), self.group_id))

# ================= SANITIZER =================
def sanitize_pdf(input_pdf):
    db = get_db()

    sha256 = compute_sha256(input_pdf)
    if db.execute("SELECT 1 FROM scans WHERE sha256=?", (sha256,)).fetchone():
        return None

    detected = detect_file_type(input_pdf)

    output_pdf = os.path.join(
        OUTPUT_DIR,
        Path(input_pdf).stem + "_SANITIZED.pdf"
    )

    cur = db.execute("""
        INSERT INTO scans
        (original_filename, sanitized_filename, input_path,
         output_path, total_score, sha256, risk_level,
         detected_type, detected_subtype)
        VALUES (?, ?, ?, ?, 0, ?, 'PENDING', ?, ?)
    """, (
        Path(input_pdf).name,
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

            # ---- /EmbeddedFile removal (Table 1: "Stores executables inside
            # PDF"). This name tree is where the PDF spec anchors any file
            # attached via Insert > Object / File Attachment, independent of
            # whether a page-level annotation also points at it. Removing
            # only the annotation (below) and leaving this tree in place
            # would leave the embedded payload intact and still retrievable
            # via the catalog, so both must be removed together.
            if Name.EmbeddedFiles in names_dict:
                report.removed("EmbeddedFile", "Catalog",
                                "Removed /Names/EmbeddedFiles tree")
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

                    # 🔧 FIX: Remove direct URI links (prevents click-through)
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

                    # ---- FileAttachment annotation removal (page-level
                    # anchor for an embedded file). Dropped as a whole
                    # rather than just stripping /FS, since a FileAttachment
                    # annotation with no file spec left behind is itself a
                    # dangling/broken icon on the page.
                    if annot.get(Name.Subtype) == Name.FileAttachment:
                        report.removed("FileAttachment", pid,
                                        "Dropped file attachment annotation")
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


# ====================================================================
# ================= PPT / OLE / OOXML CDR EXTENSION ====================
# ADDITIVE ONLY — PDF LOGIC ABOVE IS UNTOUCHED
# ====================================================================

import zipfile
import shutil
import xml.etree.ElementTree as ET

OOXML_EXTENSIONS = (".ppt", ".pptx", ".docx", ".xlsx")

# ================= OOXML NAMESPACES =================
CT_NS = "http://schemas.openxmlformats.org/package/2006/content-types"
PR_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
SS_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"


def _qn(ns, tag):
    return f"{{{ns}}}{tag}"


def sanitize_ppt_ooxml(input_path: str, output_path: str | None = None) -> str:
    """
    Sanitize an OOXML package (docx/pptx/xlsx) using the dependency-aware CDR engine.
    """
    input_file = Path(input_path)
    if output_path is None:
        output_path = str(
            Path(OUTPUT_DIR) / f"{input_file.stem}_SANITIZED{input_file.suffix}"
        )
        print(f"[DEBUG] Writing to: {output_path}")

        OOXMLCDREngine().sanitize(str(input_file), output_path)

        print(f"[DEBUG] Exists afterwards: {Path(output_path).exists()}")

    OOXMLCDREngine().sanitize(str(input_file), output_path)
    return output_path

