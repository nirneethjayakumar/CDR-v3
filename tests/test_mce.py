"""
tests.test_mce
==============

Comprehensive test suite for ISO/IEC 29500-3 Markup Compatibility and Extensibility (MCE)
branch evaluation, tag restructuring, and CDR pipeline integration.
"""

from __future__ import annotations

import io
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
import pytest

from core_engine.ooxml.mce_processor import (
    MCE_NAMESPACE,
    MCEProcessor,
    DEFAULT_SUPPORTED_NAMESPACES,
)
from core_engine.ooxml.graph_builder import Builder
from core_engine.ooxml.cdr_engine import OOXMLCDREngine


def _clean_xml(xml_str: str) -> str:
    """Normalize XML string for comparison."""
    root = ET.fromstring(xml_str)
    return ET.tostring(root, encoding="utf-8").decode("utf-8")


def test_mce_choice_selected_when_requires_supported():
    raw_xml = f"""<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
               xmlns:mc="{MCE_NAMESPACE}"
               xmlns:w14="http://schemas.microsoft.com/office/word/2010/wordml"
               mc:Ignorable="w14">
        <w:body>
            <w:p>
                <mc:AlternateContent>
                    <mc:Choice Requires="w14">
                        <w:r><w:t>Modern Word 2010 Content</w:t></w:r>
                    </mc:Choice>
                    <mc:Fallback>
                        <w:r><w:t>Legacy Fallback Content</w:t></w:r>
                    </mc:Fallback>
                </mc:AlternateContent>
            </w:p>
        </w:body>
    </w:document>"""

    root = ET.fromstring(raw_xml)
    processor = MCEProcessor()
    processed = processor.evaluate_and_restructure(root, raw_xml)

    body = processed.find("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}body")
    assert body is not None
    p = body.find("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}p")
    assert p is not None

    # AlternateContent container should be eliminated
    assert p.find(f"{{{MCE_NAMESPACE}}}AlternateContent") is None

    # Modern choice should be inlined into p
    r = p.find("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}r")
    assert r is not None
    t = r.find("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}t")
    assert t is not None
    assert t.text == "Modern Word 2010 Content"


def test_mce_fallback_selected_when_requires_unsupported():
    raw_xml = f"""<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
               xmlns:mc="{MCE_NAMESPACE}"
               xmlns:future="http://schemas.microsoft.com/office/future/unknown">
        <w:body>
            <w:p>
                <mc:AlternateContent>
                    <mc:Choice Requires="future">
                        <w:r><w:t>Unknown Future Content</w:t></w:r>
                    </mc:Choice>
                    <mc:Fallback>
                        <w:r><w:t>Safe Fallback Content</w:t></w:r>
                    </mc:Fallback>
                </mc:AlternateContent>
            </w:p>
        </w:body>
    </w:document>"""

    root = ET.fromstring(raw_xml)
    processor = MCEProcessor()
    processed = processor.evaluate_and_restructure(root, raw_xml)

    p = processed.find(".//{http://schemas.openxmlformats.org/wordprocessingml/2006/main}p")
    assert p is not None
    assert p.find(f"{{{MCE_NAMESPACE}}}AlternateContent") is None

    # Fallback should be selected and inlined
    t = p.find(".//{http://schemas.openxmlformats.org/wordprocessingml/2006/main}t")
    assert t is not None
    assert t.text == "Safe Fallback Content"


def test_mce_dropped_when_neither_choice_nor_fallback_satisfied():
    raw_xml = f"""<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
               xmlns:mc="{MCE_NAMESPACE}"
               xmlns:future="http://schemas.microsoft.com/office/future/unknown">
        <w:body>
            <w:p>
                <mc:AlternateContent>
                    <mc:Choice Requires="future">
                        <w:r><w:t>Unknown Without Fallback</w:t></w:r>
                    </mc:Choice>
                </mc:AlternateContent>
            </w:p>
        </w:body>
    </w:document>"""

    root = ET.fromstring(raw_xml)
    processor = MCEProcessor()
    processed = processor.evaluate_and_restructure(root, raw_xml)

    p = processed.find(".//{http://schemas.openxmlformats.org/wordprocessingml/2006/main}p")
    assert p is not None
    assert len(list(p)) == 0  # AlternateContent dropped, p is empty


def test_mce_multiple_choices_evaluates_in_order():
    raw_xml = f"""<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
               xmlns:mc="{MCE_NAMESPACE}"
               xmlns:future1="http://schemas.microsoft.com/office/future/1"
               xmlns:w15="http://schemas.microsoft.com/office/word/2012/wordml">
        <w:body>
            <w:p>
                <mc:AlternateContent>
                    <mc:Choice Requires="future1">
                        <w:r><w:t>Choice 1 (Unknown)</w:t></w:r>
                    </mc:Choice>
                    <mc:Choice Requires="w15">
                        <w:r><w:t>Choice 2 (Word 2013)</w:t></w:r>
                    </mc:Choice>
                    <mc:Fallback>
                        <w:r><w:t>Fallback</w:t></w:r>
                    </mc:Fallback>
                </mc:AlternateContent>
            </w:p>
        </w:body>
    </w:document>"""

    root = ET.fromstring(raw_xml)
    processor = MCEProcessor()
    processed = processor.evaluate_and_restructure(root, raw_xml)

    t = processed.find(".//{http://schemas.openxmlformats.org/wordprocessingml/2006/main}t")
    assert t is not None
    assert t.text == "Choice 2 (Word 2013)"


def test_mce_nested_alternate_content():
    raw_xml = f"""<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
               xmlns:mc="{MCE_NAMESPACE}"
               xmlns:w14="http://schemas.microsoft.com/office/word/2010/wordml"
               xmlns:w15="http://schemas.microsoft.com/office/word/2012/wordml">
        <w:body>
            <w:p>
                <mc:AlternateContent>
                    <mc:Choice Requires="w14">
                        <mc:AlternateContent>
                            <mc:Choice Requires="w15">
                                <w:r><w:t>Nested w15</w:t></w:r>
                            </mc:Choice>
                            <mc:Fallback>
                                <w:r><w:t>Nested Fallback</w:t></w:r>
                            </mc:Fallback>
                        </mc:AlternateContent>
                    </mc:Choice>
                    <mc:Fallback>
                        <w:r><w:t>Outer Fallback</w:t></w:r>
                    </mc:Fallback>
                </mc:AlternateContent>
            </w:p>
        </w:body>
    </w:document>"""

    root = ET.fromstring(raw_xml)
    processor = MCEProcessor()
    processed = processor.evaluate_and_restructure(root, raw_xml)

    t = processed.find(".//{http://schemas.openxmlformats.org/wordprocessingml/2006/main}t")
    assert t is not None
    assert t.text == "Nested w15"
    assert len(processed.findall(f".//{{{MCE_NAMESPACE}}}AlternateContent")) == 0


def _create_synthetic_ooxml_package(document_xml: str, rels_xml: str) -> bytes:
    """Helper to build an in-memory OOXML docx ZIP archive."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        # [Content_Types].xml
        content_types = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
    <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
    <Default Extension="xml" ContentType="application/xml"/>
    <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"""
        z.writestr("[Content_Types].xml", content_types)

        # _rels/.rels
        root_rels = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
    <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"""
        z.writestr("_rels/.rels", root_rels)

        # word/document.xml
        z.writestr("word/document.xml", document_xml)

        # word/_rels/document.xml.rels
        z.writestr("word/_rels/document.xml.rels", rels_xml)

    return buf.getvalue()


def test_builder_with_mce_discards_dead_branch_phantom_threat(tmp_path):
    """
    Verify that an inactive fallback branch containing a malicious relationship
    is discarded by Builder MCE preprocessing so no phantom threat enters PackageGraph.
    """
    document_xml = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
           xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
           xmlns:mc="{MCE_NAMESPACE}"
           xmlns:w14="http://schemas.microsoft.com/office/word/2010/wordml">
    <w:body>
        <w:p>
            <mc:AlternateContent>
                <mc:Choice Requires="w14">
                    <w:drawing r:id="rIdActive"/>
                </mc:Choice>
                <mc:Fallback>
                    <w:control r:id="rIdDeadThreat"/>
                </mc:Fallback>
            </mc:AlternateContent>
        </w:p>
    </w:body>
</w:document>"""

    rels_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
    <Relationship Id="rIdActive" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/image1.png"/>
    <Relationship Id="rIdDeadThreat" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/control" Target="activeX/activeX1.bin"/>
</Relationships>"""

    pkg_bytes = _create_synthetic_ooxml_package(document_xml, rels_xml)
    pkg_file = tmp_path / "test_mce.docx"
    pkg_file.write_bytes(pkg_bytes)

    builder = Builder()
    graph = builder.build(str(pkg_file))

    # Only rIdActive should be in inline_references; rIdDeadThreat in the discarded Fallback should NOT be indexed
    inline_rel_ids = [ref.relationship_id for ref in graph.inline_references.values()]
    assert "rIdActive" in inline_rel_ids
    assert "rIdDeadThreat" not in inline_rel_ids


def test_builder_with_mce_detects_threat_in_active_choice(tmp_path):
    """
    Verify that an active choice branch containing a threat relationship
    IS correctly indexed into the PackageGraph.
    """
    document_xml = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
           xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
           xmlns:mc="{MCE_NAMESPACE}"
           xmlns:w14="http://schemas.microsoft.com/office/word/2010/wordml">
    <w:body>
        <w:p>
            <mc:AlternateContent>
                <mc:Choice Requires="w14">
                    <w:control r:id="rIdActiveThreat"/>
                </mc:Choice>
                <mc:Fallback>
                    <w:r><w:t>Benign Fallback</w:t></w:r>
                </mc:Fallback>
            </mc:AlternateContent>
        </w:p>
    </w:body>
</w:document>"""

    rels_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
    <Relationship Id="rIdActiveThreat" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/control" Target="activeX/activeX1.bin"/>
</Relationships>"""

    pkg_bytes = _create_synthetic_ooxml_package(document_xml, rels_xml)
    pkg_file = tmp_path / "test_mce_threat.docx"
    pkg_file.write_bytes(pkg_bytes)

    builder = Builder()
    graph = builder.build(str(pkg_file))

    inline_rel_ids = [ref.relationship_id for ref in graph.inline_references.values()]
    assert "rIdActiveThreat" in inline_rel_ids


def test_full_cdr_pipeline_with_mce(tmp_path):
    """
    End-to-end test verifying that OOXMLCDREngine processes, detects, disarms,
    and reconstructs an OOXML document containing MCE structures.
    """
    document_xml = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
           xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
           xmlns:mc="{MCE_NAMESPACE}"
           xmlns:w14="http://schemas.microsoft.com/office/word/2010/wordml">
    <w:body>
        <w:p>
            <mc:AlternateContent>
                <mc:Choice Requires="w14">
                    <w:control r:id="rIdControl"/>
                </mc:Choice>
                <mc:Fallback>
                    <w:r><w:t>Fallback</w:t></w:r>
                </mc:Fallback>
            </mc:AlternateContent>
        </w:p>
    </w:body>
</w:document>"""

    rels_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
    <Relationship Id="rIdControl" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/control" Target="activeX/activeX1.bin"/>
</Relationships>"""

    pkg_bytes = _create_synthetic_ooxml_package(document_xml, rels_xml)
    in_file = tmp_path / "input.docx"
    out_file = tmp_path / "output.docx"
    in_file.write_bytes(pkg_bytes)

    engine = OOXMLCDREngine()
    report = engine.sanitize_with_report(str(in_file), str(out_file))

    assert Path(report.output_path).is_file()
    assert len(report.threat_matches) >= 1
    assert any(m.definition.category.value == "activex" for m in report.threat_matches)

    # Re-verify output package structure
    with zipfile.ZipFile(out_file, "r") as z:
        sanitized_doc_xml = z.read("word/document.xml").decode("utf-8")
        # Ensure AlternateContent is structured and the threat relationship is disarmed
        assert "rIdControl" not in sanitized_doc_xml
