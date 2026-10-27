"""
security.py — Upload Security, Input Hardening, and Resource Protection Subsystem.

Provides:
- Path traversal verification
- Filename sanitization & size validation
- Zip bomb & archive bomb defense
- XML parser hardening (XXE & entity expansion prevention)
- Temporary file management & orphan cleanup
"""

from __future__ import annotations

import io
import logging
import os
import time
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Optional, Set
from werkzeug.utils import secure_filename

logger = logging.getLogger(__name__)

ALLOWED_EXTENSIONS = {".pdf", ".pptx", ".docx", ".xlsx"}
MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024  # 50 MB limit per file

# Zip Bomb & Archive Safeguards
MAX_ZIP_MEMBERS = 5000
MAX_ZIP_UNCOMPRESSED_BYTES = 250 * 1024 * 1024  # 250 MB max extracted total
MAX_ZIP_COMPRESSION_RATIO = 100.0  # Max 100:1 compression ratio limit

# XML Parser Hardening Safeguards
MAX_XML_DEPTH = 50  # Maximum tag nesting depth to prevent call stack exhaustion
MAX_XML_ATTRIBUTES_PER_ELEMENT = 200  # Prevent quadratic duplicate-attribute checks
MAX_XML_NAME_LENGTH = 256  # Prevent buffer overflow / memory bloat from identifier spam
MAX_XML_NAMESPACES = 50  # Maximum declared namespaces per XML part

# PDF Decompression Bomb & Stream Safeguards
MAX_PDF_STREAM_UNCOMPRESSED_BYTES = 50 * 1024 * 1024  # 50 MB max per stream
MAX_PDF_TOTAL_UNCOMPRESSED_BYTES = 250 * 1024 * 1024  # 250 MB max extracted total per PDF
MAX_PDF_STREAM_COMPRESSION_RATIO = 100.0  # Max 100:1 compression ratio limit
MAX_PDF_FILTER_CHAIN_LENGTH = 2  # Max chained filters (e.g. [/FlateDecode, /ASCII85Decode])
MAX_PDF_XOBJECT_NESTING_DEPTH = 8  # Max depth of Form XObject hierarchy


class SecurityError(Exception):
    """Base exception for security boundary violations."""
    pass


class ZipSecurityError(SecurityError):
    """Raised when an archive violates zip bomb or path traversal limits."""
    pass


class XMLSecurityError(SecurityError):
    """Raised when XML input contains prohibited entities, DTDs, or malformed payloads."""
    pass


def verify_safe_path(target_path: str | Path, base_dir: str | Path) -> Path:
    """
    Verifies that target_path resolves strictly within base_dir to prevent path traversal.
    Raises ValueError if target_path escapes base_dir.
    """
    resolved_base = Path(base_dir).resolve()
    resolved_target = Path(target_path).resolve()

    try:
        resolved_target.relative_to(resolved_base)
    except ValueError:
        raise ValueError(
            f"Path traversal detected: '{target_path}' resolves outside allowed base directory '{base_dir}'"
        )

    return resolved_target


def sanitize_upload_filename(filename: str, allowed_extensions: Optional[Set[str]] = None) -> tuple[str, str, bool]:
    """
    Sanitizes upload filename and checks extension against whitelist.
    Returns (sanitized_name, extension, is_valid).
    """
    if not filename:
        return "", "", False

    cleaned_name = secure_filename(os.path.basename(filename))
    if not cleaned_name:
        return "", "", False

    ext = Path(cleaned_name).suffix.lower()
    allowed = allowed_extensions or ALLOWED_EXTENSIONS
    is_valid = ext in allowed

    return cleaned_name, ext, is_valid


def validate_file_size(file_path: str | Path, max_bytes: int = MAX_FILE_SIZE_BYTES) -> tuple[bool, int]:
    """
    Verifies on-disk file size does not exceed max_bytes limit.
    Returns (is_valid, actual_size_bytes).
    """
    path = Path(file_path)
    if not path.is_file():
        return False, 0

    size = path.stat().st_size
    return (size <= max_bytes and size > 0), size


# ====================================================================
# ZIP BOMB & ARCHIVE HARDENING
# ====================================================================

def inspect_zip_archive(
    zip_path: str | Path,
    max_entries: int = MAX_ZIP_MEMBERS,
    max_total_uncompressed_bytes: int = MAX_ZIP_UNCOMPRESSED_BYTES,
    max_compression_ratio: float = MAX_ZIP_COMPRESSION_RATIO,
) -> dict[str, Any]:
    """
    Inspects a ZIP archive for zip bombs, path traversal entries, excessive compression ratios,
    or excessive member counts before extraction or parsing.
    Raises ZipSecurityError on violation.
    """
    path = Path(zip_path)
    if not path.is_file():
        raise ZipSecurityError(f"Target archive does not exist: '{zip_path}'")

    try:
        with zipfile.ZipFile(path, "r") as z:
            members = z.infolist()
            if len(members) > max_entries:
                raise ZipSecurityError(
                    f"Archive member count ({len(members)}) exceeds maximum permitted limit ({max_entries})"
                )

            total_uncompressed = 0
            for info in members:
                # 1. Path traversal check within zip entry names
                member_name = info.filename
                if ".." in member_name or member_name.startswith("/") or member_name.startswith("\\"):
                    raise ZipSecurityError(
                        f"Zip entry contains dangerous path traversal pattern: '{member_name}'"
                    )

                comp_size = max(1, info.compress_size)
                uncomp_size = info.file_size
                total_uncompressed += uncomp_size

                # 2. Check total uncompressed payload cap
                if total_uncompressed > max_total_uncompressed_bytes:
                    raise ZipSecurityError(
                        f"Archive uncompressed size ({total_uncompressed} bytes) exceeds maximum limit "
                        f"({max_total_uncompressed_bytes} bytes)"
                    )

                # 3. Check compression ratio for individual non-empty files (>1KB)
                if uncomp_size > 1024:
                    ratio = uncomp_size / comp_size
                    if ratio > max_compression_ratio:
                        raise ZipSecurityError(
                            f"Zip bomb detected on entry '{member_name}': compression ratio {ratio:.1f}:1 "
                            f"exceeds safety threshold {max_compression_ratio}:1"
                        )

            return {
                "member_count": len(members),
                "total_uncompressed_bytes": total_uncompressed,
                "compressed_size_bytes": path.stat().st_size,
            }
    except zipfile.BadZipFile as bad_zip:
        raise ZipSecurityError(f"File '{zip_path}' is not a valid or non-corrupted ZIP archive: {bad_zip}")
    except Exception as exc:
        if isinstance(exc, ZipSecurityError):
            raise
        raise ZipSecurityError(f"Corrupted or malformed archive '{zip_path}': {exc}")


# ====================================================================
# XML PARSER HARDENING (XXE & ENTITY EXPANSION DEFENSE)
# ====================================================================

def validate_xml_tree_structure(
    root: Any,
    max_depth: int = MAX_XML_DEPTH,
    max_attributes_per_element: int = MAX_XML_ATTRIBUTES_PER_ELEMENT,
    max_name_length: int = MAX_XML_NAME_LENGTH,
    max_namespaces: int = MAX_XML_NAMESPACES,
) -> None:
    """
    Validates structural properties of an XML tree to prevent DoS attacks:
    - Stack exhaustion via excessive nesting depth
    - Quadratic parsing / duplicate attribute checking via attribute bloat
    - Namespace explosion attacks
    - Excessive identifier lengths
    Raises XMLSecurityError on violation.
    """
    stack = [(root, 1)]
    namespaces: set[str] = set()

    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise XMLSecurityError(
                f"XML nesting depth ({depth}) exceeds safety ceiling ({max_depth}). "
                f"Potential stack exhaustion attack."
            )

        tag = getattr(node, "tag", "")
        if isinstance(tag, str):
            if len(tag) > max_name_length:
                raise XMLSecurityError(
                    f"XML tag name length ({len(tag)}) exceeds safety limit ({max_name_length})."
                )
            if tag.startswith("{") and "}" in tag:
                ns = tag[1:tag.index("}")]
                namespaces.add(ns)
                if len(namespaces) > max_namespaces:
                    raise XMLSecurityError(
                        f"XML declared namespace count ({len(namespaces)}) exceeds safety limit ({max_namespaces})."
                    )

        attrib = getattr(node, "attrib", {})
        if len(attrib) > max_attributes_per_element:
            raise XMLSecurityError(
                f"XML element attribute count ({len(attrib)}) exceeds safety limit ({max_attributes_per_element}). "
                f"Potential quadratic parsing attack."
            )

        for child in node:
            stack.append((child, depth + 1))


def safe_parse_xml(xml_source: str | bytes | Path | io.BufferedIOBase) -> ET.Element:
    """
    Parses XML data safely without resolving DTD external entities or loading remote resources.
    Uses lxml with hardened flags if available, falling back to ElementTree with entity checks.
    Enforces tree depth, attribute bloat, and namespace ceilings.
    Raises XMLSecurityError on malformed XML or entity expansion detection.
    """
    raw_bytes = b""
    try:
        if isinstance(xml_source, (str, Path)) and os.path.exists(str(xml_source)):
            raw_bytes = Path(xml_source).read_bytes()
        elif isinstance(xml_source, bytes):
            raw_bytes = xml_source
        elif isinstance(xml_source, str):
            raw_bytes = xml_source.encode("utf-8", errors="replace")
        elif hasattr(xml_source, "read"):
            raw_bytes = xml_source.read()

        if b"<!DOCTYPE" in raw_bytes or b"<!ENTITY" in raw_bytes:
            raise XMLSecurityError("DOCTYPE declarations and custom DTD entities are prohibited for security.")

        from lxml import etree as lxml_etree
        parser = lxml_etree.XMLParser(
            resolve_entities=False,
            no_network=True,
            load_dtd=False,
            huge_tree=False,
            remove_comments=False,
        )
        root = lxml_etree.fromstring(raw_bytes, parser)
        validate_xml_tree_structure(root)
        return root
    except XMLSecurityError:
        raise
    except ImportError:
        pass  # Fall back to standard ET below
    except Exception as exc:
        raise XMLSecurityError(f"XML Security Validation Failure: {exc}")

    try:
        content = raw_bytes.decode("utf-8", errors="replace")
        root = ET.fromstring(content)
        validate_xml_tree_structure(root)
        return root
    except XMLSecurityError:
        raise
    except Exception as exc:
        raise XMLSecurityError(f"Malformed or unsafe XML payload: {exc}")


# ====================================================================
# TEMPORARY FILE MANAGEMENT & CLEANUP
# ====================================================================

def sweep_orphaned_temp_files(target_dir: str | Path, max_age_seconds: int = 3600) -> int:
    """
    Removes temporary files in target_dir older than max_age_seconds.
    Returns count of cleaned files.
    """
    dir_path = Path(target_dir)
    if not dir_path.is_dir():
        return 0

    now = time.time()
    removed_count = 0

    for item in dir_path.glob("*"):
        if item.is_file():
            try:
                age = now - item.stat().st_mtime
                if age > max_age_seconds:
                    item.unlink()
                    removed_count += 1
                    logger.info("Cleaned orphaned temporary file: %s (age=%.1fs)", item, age)
            except OSError as exc:
                logger.warning("Could not remove temp file '%s': %s", item, exc)

    return removed_count
