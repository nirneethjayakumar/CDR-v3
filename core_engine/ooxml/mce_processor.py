"""
core_engine.ooxml.mce_processor
===========================

ISO/IEC 29500-3 / ECMA-376 Part 3 Markup Compatibility and Extensibility (MCE)
processing and tag restructuring component for the OOXML CDR pipeline.

Architectural responsibility
-----------------------------
This module evaluates `<mc:AlternateContent>` constructs within OOXML XML parts,
selecting the appropriate `<mc:Choice>` or `<mc:Fallback>` branch based on
the engine's supported namespace profile, inlining the selected content into
the parent XML tree, and discarding inactive branches.

This eliminates dormant branches where malicious payloads can hide and
ensures that the PackageGraph intermediate representation (IR) reflects
only active, valid document nodes.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Dict, Iterable, Optional, Set

MCE_NAMESPACE = "http://schemas.openxmlformats.org/markup-compatibility/2006"
MCE_PREFIX = f"{{{MCE_NAMESPACE}}}"

# Canonical OpenXML and Microsoft Office version extension namespaces
DEFAULT_SUPPORTED_NAMESPACES: Dict[str, str] = {
    "w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
    "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
    "m": "http://schemas.openxmlformats.org/officeDocument/2006/math",
    "v": "urn:schemas-microsoft-com:vml",
    "wp": "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing",
    "w10": "urn:schemas-microsoft-com:office:word",
    "a": "http://schemas.openxmlformats.org/drawingml/2006/main",
    "pic": "http://schemas.openxmlformats.org/drawingml/2006/picture",
    "c": "http://schemas.openxmlformats.org/drawingml/2006/chart",
    "dgm": "http://schemas.openxmlformats.org/drawingml/2006/diagram",
    "lc": "http://schemas.openxmlformats.org/drawingml/2006/lockedCanvas",
    "w14": "http://schemas.microsoft.com/office/word/2010/wordml",
    "w15": "http://schemas.microsoft.com/office/word/2012/wordml",
    "w16": "http://schemas.microsoft.com/office/word/2018/wordml/cex",
    "w16cid": "http://schemas.microsoft.com/office/word/2016/wordml/cid",
    "w16se": "http://schemas.microsoft.com/office/word/2015/wordml/symex",
    "w16cex": "http://schemas.microsoft.com/office/word/2018/wordml/cex",
    "w16sdtdh": "http://schemas.microsoft.com/office/word/2020/wordml/sdtdatahash",
    "wp14": "http://schemas.microsoft.com/office/word/2010/wordprocessingDrawing",
    "wps": "http://schemas.microsoft.com/office/word/2010/wordprocessingShape",
    "wpg": "http://schemas.microsoft.com/office/word/2010/wordprocessingGroup",
    "o": "urn:schemas-microsoft-com:office:office",
    "cx": "http://schemas.microsoft.com/office/drawing/2014/chartex",
    "mc": MCE_NAMESPACE,
    "p": "http://schemas.openxmlformats.org/presentationml/2006/main",
    "p14": "http://schemas.microsoft.com/office/powerpoint/2010/main",
    "p15": "http://schemas.microsoft.com/office/powerpoint/2012/main",
    "p16": "http://schemas.microsoft.com/office/powerpoint/2015/main",
    "x": "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
    "x14": "http://schemas.microsoft.com/office/spreadsheetml/2009/9/main",
    "x14ac": "http://schemas.microsoft.com/office/spreadsheetml/2009/9/ac",
    "x15": "http://schemas.microsoft.com/office/spreadsheetml/2010/11/main",
    "x16": "http://schemas.microsoft.com/office/spreadsheetml/2015/02/main",
    "x16r2": "http://schemas.microsoft.com/office/spreadsheetml/2015/02/main",
    "xr": "http://schemas.microsoft.com/office/spreadsheetml/2014/revision",
    "xr6": "http://schemas.microsoft.com/office/spreadsheetml/2016/revision6",
    "xr10": "http://schemas.microsoft.com/office/spreadsheetml/2016/revision10",
    "xr2": "http://schemas.microsoft.com/office/spreadsheetml/2015/revision2",
    "b": "http://schemas.openxmlformats.org/officeDocument/2006/bibliography",
    "sl": "http://schemas.openxmlformats.org/schemaLibrary/2006/main",
    "a14": "http://schemas.microsoft.com/office/drawing/2010/main",
    "a15": "http://schemas.microsoft.com/office/drawing/2012/main",
    "a16": "http://schemas.microsoft.com/office/drawing/2014/main",
}


class MCEError(Exception):
    """Raised for any malformed MCE structure or evaluation error."""
    pass


class MCEProcessor:
    """
    Evaluates ISO/IEC 29500-3 Markup Compatibility and Extensibility constructs
    and restructures XML trees into clean, canonical representations.
    """

    def __init__(
        self,
        supported_namespaces: Optional[Iterable[str]] = None,
        supported_prefixes: Optional[Iterable[str]] = None,
    ) -> None:
        """
        Initialize MCE processor with known namespace profiles.
        """
        if supported_namespaces is None:
            self._supported_namespaces: Set[str] = set(DEFAULT_SUPPORTED_NAMESPACES.values())
        else:
            self._supported_namespaces = set(supported_namespaces)

        if supported_prefixes is None:
            self._supported_prefixes: Set[str] = set(DEFAULT_SUPPORTED_NAMESPACES.keys())
        else:
            self._supported_prefixes = set(supported_prefixes)

    def evaluate_and_restructure(
        self,
        root: ET.Element,
        raw_xml: Optional[bytes | str] = None,
    ) -> ET.Element:
        """
        Perform MCE branch evaluation and tag restructuring on the XML tree.

        Traverses the tree, resolves <mc:AlternateContent> blocks, inlines the
        selected branch into the parent, discards unselected branches, and
        cleans up MCE-specific attributes.
        """
        prefix_map = self._extract_prefixes(root, raw_xml)
        self._evaluate_tree(root, prefix_map)
        self._clean_mce_attributes(root)
        return root

    def _extract_prefixes(
        self,
        root: ET.Element,
        raw_xml: Optional[bytes | str] = None,
    ) -> Dict[str, str]:
        """
        Extract declared xmlns prefix-to-URI mappings from raw text and tree.
        """
        prefix_map: Dict[str, str] = dict(DEFAULT_SUPPORTED_NAMESPACES)

        if raw_xml is not None:
            text = raw_xml.decode("utf-8", errors="ignore") if isinstance(raw_xml, bytes) else raw_xml
            for prefix, uri in re.findall(r'xmlns:([a-zA-Z0-9_-]+)="([^"]+)"', text):
                prefix_map[prefix] = uri

        # Also inspect attributes on elements
        for elem in root.iter():
            for attr, val in elem.attrib.items():
                if attr.startswith("xmlns:"):
                    p = attr.split(":", 1)[1]
                    prefix_map[p] = val

        return prefix_map

    def _evaluate_tree(self, root: ET.Element, prefix_map: Dict[str, str]) -> None:
        """
        Process all <mc:AlternateContent> elements in bottom-up (post-order) order.
        """
        # Build parent map
        parent_map: Dict[ET.Element, ET.Element] = {c: p for p in root.iter() for c in p}

        # Collect all AlternateContent elements
        target_tag = f"{MCE_PREFIX}AlternateContent"
        alt_contents = [elem for elem in root.iter() if elem.tag == target_tag]

        # Process bottom-up (reverse order of document appearance)
        for alt in reversed(alt_contents):
            parent = parent_map.get(alt)
            if parent is None:
                continue

            selected_branch = self._select_branch(alt, prefix_map)
            self._inline_branch(parent, alt, selected_branch)

            # Re-update parent_map for subsequent iterations
            parent_map = {c: p for p in root.iter() for c in p}

    def _select_branch(
        self,
        alt_content: ET.Element,
        prefix_map: Dict[str, str],
    ) -> Optional[ET.Element]:
        """
        Evaluate branches of an <mc:AlternateContent> container according to ISO/IEC 29500-3.

        Returns the selected <mc:Choice> or <mc:Fallback> element, or None if neither matches.
        """
        choice_tag = f"{MCE_PREFIX}Choice"
        fallback_tag = f"{MCE_PREFIX}Fallback"

        # 1. Evaluate Choices in document order
        for child in alt_content:
            if child.tag == choice_tag:
                requires = child.attrib.get("Requires") or child.attrib.get(f"{MCE_PREFIX}Requires")
                if requires and self._requires_satisfied(requires, prefix_map):
                    return child

        # 2. If no Choice satisfied, evaluate Fallback
        for child in alt_content:
            if child.tag == fallback_tag:
                return child

        return None

    def _requires_satisfied(self, requires_attr: str, prefix_map: Dict[str, str]) -> bool:
        """
        Check whether all namespace prefixes listed in 'Requires' are supported.
        """
        required_prefixes = requires_attr.strip().split()
        if not required_prefixes:
            return False

        for prefix in required_prefixes:
            uri = prefix_map.get(prefix)
            if uri is not None:
                if uri not in self._supported_namespaces and prefix not in self._supported_prefixes:
                    return False
            else:
                if prefix not in self._supported_prefixes:
                    return False

        return True

    def _inline_branch(
        self,
        parent: ET.Element,
        alt_content: ET.Element,
        selected_branch: Optional[ET.Element],
    ) -> None:
        """
        Replace <mc:AlternateContent> in parent with the contents of selected_branch.
        Preserves XML text nodes, tails, and child element order.
        """
        try:
            alt_index = list(parent).index(alt_content)
        except ValueError:
            return

        tail_text = alt_content.tail or ""

        if selected_branch is None:
            # Drop entire AlternateContent, attaching its tail to previous sibling or parent
            if tail_text:
                if alt_index > 0:
                    prev_sib = parent[alt_index - 1]
                    prev_sib.tail = (prev_sib.tail or "") + tail_text
                else:
                    parent.text = (parent.text or "") + tail_text
            parent.remove(alt_content)
            return

        # Extract children and leading text from selected branch
        branch_children = list(selected_branch)
        branch_text = selected_branch.text or ""

        # Attach branch text to preceding sibling or parent
        if branch_text:
            if alt_index > 0:
                prev_sib = parent[alt_index - 1]
                prev_sib.tail = (prev_sib.tail or "") + branch_text
            else:
                parent.text = (parent.text or "") + branch_text

        # Insert branch children into parent at alt_index
        insert_idx = alt_index
        for child in branch_children:
            selected_branch.remove(child)
            parent.insert(insert_idx, child)
            insert_idx += 1

        # Preserve tail on the last inserted child or preceding element
        if tail_text:
            if branch_children:
                last_child = branch_children[-1]
                last_child.tail = (last_child.tail or "") + tail_text
            elif alt_index > 0:
                prev_sib = parent[alt_index - 1]
                prev_sib.tail = (prev_sib.tail or "") + tail_text
            else:
                parent.text = (parent.text or "") + tail_text

        # Remove the AlternateContent wrapper
        parent.remove(alt_content)

    def _clean_mce_attributes(self, root: ET.Element) -> None:
        """
        Clean up or normalize MCE attributes such as mc:Ignorable across elements.
        """
        ignorable_key = f"{MCE_PREFIX}Ignorable"
        for elem in root.iter():
            if ignorable_key in elem.attrib:
                val = elem.attrib[ignorable_key].strip()
                if not val:
                    del elem.attrib[ignorable_key]
