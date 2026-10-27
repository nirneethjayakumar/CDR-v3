"""
core_engine.pdf.screener
========================
Pre-parser lexical triage screener based on Didier Stevens' PDFID logic.
Operates purely at the byte layer with zero C++ parser dependencies.

Architectural Responsibility
----------------------------
Executes as a fast circuit-breaker BEFORE invoking heavy C++ AST parsing
(pikepdf/QPDF). Detects:
  1. Token obfuscations (hex-encoded names like /#4a#61vaScript).
  2. Stream / object density bombs (e.g., thousands of /ObjStm objects).
  3. Active content keyword counts (/JavaScript, /OpenAction, /Launch, etc.).

If a parser-bomb or evasion pattern is detected, the screener fails closed,
protecting the C++ parser from heap exhaustion, recursion overflows, or
process-killing segmentation faults.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Mapping, Optional, Tuple, Union


# Standard PDF active content keyword markers
SUSPICIOUS_TAGS: Tuple[bytes, ...] = (
    b"/JavaScript",
    b"/JS",
    b"/OpenAction",
    b"/AA",
    b"/Launch",
    b"/EmbeddedFiles",
    b"/RichMedia",
    b"/AcroForm",
    b"/XFA",
    b"/ObjStm",
    b"/URI",
    b"/SubmitForm",
    b"/ImportData",
    b"/XObject",
)

# Hard safety ceilings to prevent parser-level Denial of Service
DEFAULT_MAX_OBJSTM_COUNT = 500
DEFAULT_MAX_HEX_OBFUSCATIONS = 10
DEFAULT_MAX_XOBJECT_COUNT = 1000


class PDFPreTriageError(Exception):
    """Raised when PDFID detects parser exploitation constructs or DoS bombs."""
    pass


@dataclass(frozen=True)
class PDFIDReport:
    """Immutable forensic triage report produced by PDFIDScreener."""

    is_safe_to_parse: bool
    obfuscation_count: int
    tag_counts: Mapping[str, int]
    risk_level: str
    rejection_reason: str = ""
    total_bytes: int = 0


class PDFIDScreener:
    """
    Pre-parser lexical screener.
    Inspects raw PDF bytes without evaluating xref tables or constructing an AST.
    """

    def __init__(
        self,
        max_objstm_count: int = DEFAULT_MAX_OBJSTM_COUNT,
        max_hex_obfuscations: int = DEFAULT_MAX_HEX_OBFUSCATIONS,
        max_xobject_count: int = DEFAULT_MAX_XOBJECT_COUNT,
    ) -> None:
        self.max_objstm_count = max_objstm_count
        self.max_hex_obfuscations = max_hex_obfuscations
        self.max_xobject_count = max_xobject_count

    def inspect(self, file_path_or_bytes: Union[str, Path, bytes]) -> PDFIDReport:
        """
        Scan a PDF file or raw bytes and return a PDFIDReport.
        """
        if isinstance(file_path_or_bytes, (str, Path)):
            path = Path(file_path_or_bytes)
            if not path.is_file():
                raise FileNotFoundError(f"PDF file not found: {path}")
            raw_data = path.read_bytes()
        elif isinstance(file_path_or_bytes, bytes):
            raw_data = file_path_or_bytes
        else:
            raise TypeError(f"Expected str, Path, or bytes, got {type(file_path_or_bytes)}")

        total_bytes = len(raw_data)
        tag_counts: Dict[str, int] = {}

        # 1. Detect Hex-Encoded Name Obfuscation (e.g. /J#61vaScript or /#4a#61)
        # In PDF spec (ISO 32000-1 section 7.3.5), any character in a Name can be represented as #XX
        hex_name_pattern = re.compile(rb"/([^\s<>/\[\]()]*#[0-9a-fA-F]{2}[^\s<>/\[\]()]*)")
        matches = hex_name_pattern.findall(raw_data)
        obfuscated_count = len(matches)

        if obfuscated_count > self.max_hex_obfuscations:
            return PDFIDReport(
                is_safe_to_parse=False,
                obfuscation_count=obfuscated_count,
                tag_counts=dict(tag_counts),
                risk_level="CRITICAL",
                rejection_reason=(
                    f"Abnormal PDF token obfuscation detected: {obfuscated_count} hex-escaped "
                    f"names exceeds threshold ({self.max_hex_obfuscations}). Potential parser "
                    f"differential evasion attack."
                ),
                total_bytes=total_bytes,
            )

        # 2. Count standard risk tokens using linear byte search
        for tag in SUSPICIOUS_TAGS:
            tag_str = tag.decode("ascii", errors="ignore")
            count = raw_data.count(tag)
            tag_counts[tag_str] = count

        # 3. Check for Object Stream (/ObjStm) Bomb
        objstm_count = tag_counts.get("/ObjStm", 0)
        if objstm_count > self.max_objstm_count:
            return PDFIDReport(
                is_safe_to_parse=False,
                obfuscation_count=obfuscated_count,
                tag_counts=dict(tag_counts),
                risk_level="CRITICAL",
                rejection_reason=(
                    f"Object stream bomb detected: {objstm_count} /ObjStm objects exceeds "
                    f"safety ceiling ({self.max_objstm_count}). Potential parser memory exhaustion."
                ),
                total_bytes=total_bytes,
            )

        # 4. Check for XObject Density Bomb
        xobject_count = tag_counts.get("/XObject", 0)
        if xobject_count > self.max_xobject_count:
            return PDFIDReport(
                is_safe_to_parse=False,
                obfuscation_count=obfuscated_count,
                tag_counts=dict(tag_counts),
                risk_level="CRITICAL",
                rejection_reason=(
                    f"XObject density bomb detected: {xobject_count} /XObject references exceeds "
                    f"safety ceiling ({self.max_xobject_count}). Potential parser memory exhaustion."
                ),
                total_bytes=total_bytes,
            )

        # 5. Assess risk level
        has_active_code = (
            tag_counts.get("/JavaScript", 0) > 0
            or tag_counts.get("/JS", 0) > 0
            or tag_counts.get("/Launch", 0) > 0
            or tag_counts.get("/OpenAction", 0) > 0
            or tag_counts.get("/AA", 0) > 0
        )
        has_embedded = tag_counts.get("/EmbeddedFiles", 0) > 0 or tag_counts.get("/RichMedia", 0) > 0

        if has_active_code or obfuscated_count > 0:
            risk_level = "HIGH"
        elif has_embedded or tag_counts.get("/AcroForm", 0) > 0:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        return PDFIDReport(
            is_safe_to_parse=True,
            obfuscation_count=obfuscated_count,
            tag_counts=dict(tag_counts),
            risk_level=risk_level,
            total_bytes=total_bytes,
        )
