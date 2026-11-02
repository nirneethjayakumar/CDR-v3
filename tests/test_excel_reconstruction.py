"""
tests.test_excel_reconstruction
===============================

Unit and integration tests for Microsoft Excel (SpreadsheetML) schema-compliant
reconstruction, namespace serialization, and container pruning in OOXML CDR.
"""

from __future__ import annotations

import io
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
import pytest

from core_engine.ooxml.cdr_engine import OOXMLCDREngine
from core_engine.ooxml.writer import (
    PackageEditor,
    PackageSerializer,
    RelationshipEditor,
    Writer,
    _PackageEntry,
)
from core_engine.core.transformation.execution_plan import (
    ExecutionPlanBuilder,
    OperationType,
    PlanOperation,
)
from core_engine.core.threats.threat_matchers import ThreatMatch
from core_engine.core.threats.threat_definition import ThreatCondition, ThreatDefinition
from core_engine.core.threats.enums import ConditionOperator, ThreatCategory, ThreatSeverity, GraphNodeType


def _create_synthetic_xlsx_package(sheet1_xml: str, sheet1_rels: str) -> bytes:
    """Build a minimal in-memory Excel .xlsx archive."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        content_types = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
    <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
    <Default Extension="xml" ContentType="application/xml"/>
    <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
    <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
    <Override PartName="/xl/calcChain.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.calcChain+xml"/>
</Types>"""
        z.writestr("[Content_Types].xml", content_types)

        root_rels = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
    <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"""
        z.writestr("_rels/.rels", root_rels)

        workbook_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
    <sheets>
        <sheet name="Sheet1" sheetId="1" r:id="rIdSheet1"/>
    </sheets>
</workbook>"""
        z.writestr("xl/workbook.xml", workbook_xml)

        wb_rels = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
    <Relationship Id="rIdSheet1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
    <Relationship Id="rIdCalc" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/calcChain" Target="calcChain.xml"/>
</Relationships>"""
        z.writestr("xl/_rels/workbook.xml.rels", wb_rels)

        z.writestr("xl/worksheets/sheet1.xml", sheet1_xml)
        z.writestr("xl/worksheets/_rels/sheet1.xml.rels", sheet1_rels)
        z.writestr("xl/calcChain.xml", """<?xml version="1.0" encoding="UTF-8" standalone="yes"?><calcChain xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><c r="A1" i="1"/></calcChain>""")

    return buf.getvalue()


def test_excel_flush_serializes_unprefixed_default_namespace():
    """Verify that sheet1.xml is serialized with the default unprefixed namespace, not x:worksheet."""
    sheet1_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
    <sheetData>
        <row r="1"><c r="A1" t="s"><v>0</v></c></row>
    </sheetData>
</worksheet>"""

    entries = {
        "xl/worksheets/sheet1.xml": _PackageEntry(data=sheet1_xml.encode("utf-8"), compression=0, external_attr=0)
    }
    pkg = PackageEditor(entries)
    root = pkg.read_xml("xl/worksheets/sheet1.xml")
    pkg.write_xml("xl/worksheets/sheet1.xml", root)
    pkg.flush()

    out_data = pkg.entries["xl/worksheets/sheet1.xml"].data.decode("utf-8")

    # Must contain default unprefixed <worksheet xmlns="...">
    assert "<worksheet " in out_data or "<worksheet>" in out_data
    # Must NOT contain <x:worksheet>
    assert "<x:worksheet" not in out_data
    assert "<x:sheetData" not in out_data


def test_excel_removes_legacy_drawing_and_drawing_completely():
    """Verify that legacyDrawing and drawing tags are completely excised when their relationship is removed."""
    sheet1_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
    <sheetData>
        <row r="1"><c r="A1"><v>100</v></c></row>
    </sheetData>
    <legacyDrawing r:id="rIdVml"/>
    <drawing r:id="rIdDraw"/>
</worksheet>"""

    entries = {
        "xl/worksheets/sheet1.xml": _PackageEntry(data=sheet1_xml.encode("utf-8"), compression=0, external_attr=0)
    }
    pkg = PackageEditor(entries)

    dummy_threat = ThreatDefinition(
        id="dummy", name="dummy", description="dummy", category=ThreatCategory.ACTIVEX,
        severity=ThreatSeverity.HIGH, node_types=frozenset({GraphNodeType.RELATIONSHIP}),
        conditions=(ThreatCondition(field="relationship_type", operator=ConditionOperator.EQUALS, value="dummy"),)
    )
    dummy_match = ThreatMatch(definition=dummy_threat, node_id="dummy_node", explanation="dummy")

    op_vml = PlanOperation(
        operation=OperationType.REMOVE_NODE,
        target_node="INLINE::xl/worksheets/sheet1.xml::1",
        threat_matches=(dummy_match,),
        explanation="Remove legacy drawing",
        metadata=(("source_part", "xl/worksheets/sheet1.xml"), ("relationship_id", "rIdVml")),
    )
    pkg.relationships.remove_inline_reference(op_vml)
    pkg.flush()

    out_data = pkg.entries["xl/worksheets/sheet1.xml"].data.decode("utf-8")
    assert "<legacyDrawing" not in out_data
    assert "<drawing" in out_data  # drawing rIdDraw is preserved


def test_excel_prunes_empty_hyperlinks_container():
    """Verify that empty <hyperlinks> container is pruned when all child hyperlinks are removed."""
    sheet1_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
    <sheetData/>
    <hyperlinks>
        <hyperlink ref="A1" r:id="rIdHlink"/>
    </hyperlinks>
</worksheet>"""

    entries = {
        "xl/worksheets/sheet1.xml": _PackageEntry(data=sheet1_xml.encode("utf-8"), compression=0, external_attr=0)
    }
    pkg = PackageEditor(entries)

    dummy_threat = ThreatDefinition(
        id="dummy", name="dummy", description="dummy", category=ThreatCategory.EXTERNAL_REFERENCE,
        severity=ThreatSeverity.MEDIUM, node_types=frozenset({GraphNodeType.RELATIONSHIP}),
        conditions=(ThreatCondition(field="relationship_type", operator=ConditionOperator.EQUALS, value="dummy"),)
    )
    dummy_match = ThreatMatch(definition=dummy_threat, node_id="dummy_node", explanation="dummy")

    op = PlanOperation(
        operation=OperationType.REMOVE_NODE,
        target_node="INLINE::xl/worksheets/sheet1.xml::1",
        threat_matches=(dummy_match,),
        explanation="Remove hyperlink",
        metadata=(("source_part", "xl/worksheets/sheet1.xml"), ("relationship_id", "rIdHlink")),
    )
    pkg.relationships.remove_inline_reference(op)
    pkg.flush()

    out_data = pkg.entries["xl/worksheets/sheet1.xml"].data.decode("utf-8")
    assert "<hyperlinks" not in out_data
    assert "<hyperlink" not in out_data


def test_excel_invalidates_calc_chain_when_sheet_modified(tmp_path):
    """Verify that calcChain.xml and its references are cleanly removed when an Excel sheet is modified."""
    sheet1_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
    <sheetData/>
    <legacyDrawing r:id="rIdVmlThreat"/>
</worksheet>"""

    sheet1_rels = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
    <Relationship Id="rIdVmlThreat" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/control" Target="../activeX/activeX1.bin"/>
</Relationships>"""

    pkg_bytes = _create_synthetic_xlsx_package(sheet1_xml, sheet1_rels)
    in_file = tmp_path / "test.xlsx"
    out_file = tmp_path / "test_sanitized.xlsx"
    in_file.write_bytes(pkg_bytes)

    engine = OOXMLCDREngine()
    report = engine.sanitize_with_report(str(in_file), str(out_file))

    assert Path(report.output_path).is_file()

    with zipfile.ZipFile(out_file, "r") as z:
        namelist = z.namelist()
        # calcChain.xml should be invalidated / removed
        assert "xl/calcChain.xml" not in namelist

        # Content_Types should not have calcChain override
        ct_data = z.read("[Content_Types].xml").decode("utf-8")
        assert "calcChain" not in ct_data

        # workbook.xml.rels should not have calcChain relationship
        wb_rels_data = z.read("xl/_rels/workbook.xml.rels").decode("utf-8")
        assert "calcChain" not in wb_rels_data

        # sheet1.xml should be valid unprefixed XML without rIdVmlThreat
        sheet_data = z.read("xl/worksheets/sheet1.xml").decode("utf-8")
        assert "<x:worksheet" not in sheet_data
        assert "rIdVmlThreat" not in sheet_data


def test_micro_sanitize_xml_scrubs_equation_editor_markers():
    """Verify that Equation Editor exploit markers (CVE-2017-11882) are scrubbed from XML/VML."""
    vml_content = b"""<xml xmlns:v="urn:schemas-microsoft-com:vml" xmlns:o="urn:schemas-microsoft-com:office:office">
    <v:shape id="_x0000_s1025" type="#_x0000_t75">
        <o:OLEObject Type="Embed" ProgID="Equation.3" ShapeID="_x0000_s1025" DrawAspect="Content" ObjectID="_1593510526"/>
    </v:shape>
</xml>"""

    sanitized = PackageSerializer._micro_sanitize_xml(vml_content)
    assert b"Equation.3" not in sanitized
    assert b"0002CE02-0000-0000-C000-000000000046" not in sanitized
    assert b"ProgID" not in sanitized
