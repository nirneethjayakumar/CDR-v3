"""
Canonical OOXML and OPC constants used throughout the engine.

This module centralizes relationship types, namespaces, content types,
and other immutable protocol constants so they are defined exactly once.
"""

from __future__ import annotations

OFFICE_DOCUMENT_RELATIONSHIP_TYPES = frozenset({
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument",
    "http://purl.oclc.org/ooxml/officeDocument/relationships/officeDocument",
})