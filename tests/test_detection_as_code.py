"""
tests/test_detection_as_code.py — Per-Rule Detection-as-Code Tests.

This module is the centrepiece of the Detection-as-Code practice:
every enabled threat definition in the JSON database has a corresponding
parametrized test case that constructs a minimal PackageGraph matching
the rule's conditions and asserts:

    1. The correct ThreatDefinition fires (by rule ID).
    2. The match is on the expected node.
    3. The produced ThreatMatch is well-formed.
    4. The rule does NOT fire on a deliberately non-matching graph.

Adding a new rule to the JSON database without a corresponding fixture
here will cause ``test_rule_coverage_is_complete`` to fail, enforcing
the invariant that every rule is independently tested.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import pytest

from core_engine.core.entities import (
    ContentType,
    ContentTypeKind,
    NodeId,
    PackageGraph,
    PackagePart,
    Relationship,
    RelationshipPart,
    EdgeType,
    TargetMode,
)
from core_engine.core.threats.enums import (
    ConditionOperator,
    GraphNodeType,
    ThreatCategory,
    ThreatSeverity,
)
from core_engine.core.threats.threat_definition import ThreatCondition, ThreatDefinition
from core_engine.core.threats.threat_loader import ThreatLoader
from core_engine.core.threats.threat_matcher_factory import ThreatMatcherFactory
from core_engine.core.threats.threat_matchers import DeclarativeThreatMatcher, ThreatMatch


# ── Paths ──────────────────────────────────────────────────────────────

DATABASE_DIR = (
    Path(__file__).resolve().parents[1]
    / "core_engine"
    / "ooxml"
    / "threats"
    / "database"
)

RELATIONSHIP_THREATS_PATH = DATABASE_DIR / "relationship_threats.json"
CONTENT_TYPE_THREATS_PATH = DATABASE_DIR / "content_types_threats.json"


# ── Loader helper ──────────────────────────────────────────────────────

def _load_all_definitions() -> dict[str, ThreatDefinition]:
    """Load every enabled definition from the production databases, keyed by ID."""
    loader = ThreatLoader()
    definitions = loader.load([RELATIONSHIP_THREATS_PATH, CONTENT_TYPE_THREATS_PATH])
    return {d.id: d for d in definitions}


_ALL_DEFINITIONS = _load_all_definitions()


# ── Graph construction helpers ─────────────────────────────────────────

def _relationship_graph(
    relationship_type: str,
    target_mode: TargetMode = TargetMode.INTERNAL,
    target_uri: str = "part.xml",
    resolved_part: Optional[str] = None,
    is_malformed_path: bool = False,
) -> tuple[PackageGraph, str]:
    """Build a minimal graph containing one relationship node."""
    graph = PackageGraph()
    rels_name = "_rels/.rels"
    rel_id_str = "rId1"
    node_id = NodeId.relationship(rels_name, rel_id_str)

    graph.add_relationship(
        Relationship(
            id=node_id,
            relationship_type=relationship_type,
            target_uri=target_uri,
            target_mode=target_mode,
            resolved_part=resolved_part,
            is_malformed_path=is_malformed_path,
        )
    )
    return graph, node_id


def _relationship_part_graph(
    is_malformed_path: bool = False,
) -> tuple[PackageGraph, str]:
    """Build a minimal graph containing one relationship_part node."""
    graph = PackageGraph()
    part_name = "word/document.xml"
    rels_name = "word/_rels/document.xml.rels"

    graph.add_part(PackagePart(name=part_name))
    graph.add_relationship_part(
        RelationshipPart(
            name=rels_name,
            owning_part=part_name,
            is_malformed_path=is_malformed_path,
        )
    )

    part_node = NodeId.part(part_name)
    rels_node = NodeId.relationship_part(rels_name)
    graph.add_edge(part_node, rels_node, EdgeType.STRUCTURAL)

    return graph, rels_node


def _content_type_graph(
    content_type_value: str,
    part_name: str = "word/vbaProject.bin",
) -> tuple[PackageGraph, str]:
    """Build a minimal graph containing one Override content-type node."""
    graph = PackageGraph()

    graph.add_part(PackagePart(name=part_name))
    ct = ContentType(
        part_name=f"/{part_name}",
        content_type=content_type_value,
        kind=ContentTypeKind.OVERRIDE,
    )
    graph.add_content_type(ct)

    part_node = NodeId.part(part_name)
    ct_node = NodeId.content_type(f"/{part_name}")
    graph.add_edge(part_node, ct_node, EdgeType.CONTENT_TYPE)

    return graph, ct_node


# ═══════════════════════════════════════════════════════════════════════
# RELATIONSHIP RULE TESTS
# ═══════════════════════════════════════════════════════════════════════

class TestRelActivexControl001:
    """REL-ACTIVEX-CONTROL-001: ActiveX Control Relationship."""

    RULE_ID = "REL-ACTIVEX-CONTROL-001"

    def test_fires_on_activex_relationship(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _relationship_graph(
            relationship_type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/control",
        )
        result = matcher.matches(graph, node_id)

        assert result is not None
        assert isinstance(result, ThreatMatch)
        assert result.definition.id == self.RULE_ID
        assert result.definition.category is ThreatCategory.ACTIVEX
        assert result.definition.severity is ThreatSeverity.CRITICAL
        assert result.node_id == node_id

    def test_does_not_fire_on_image_relationship(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _relationship_graph(
            relationship_type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image",
        )
        assert matcher.matches(graph, node_id) is None


class TestRelExternalHyperlink001:
    """REL-EXTERNAL-HYPERLINK-001: External Hyperlink Relationship."""

    RULE_ID = "REL-EXTERNAL-HYPERLINK-001"

    def test_fires_on_external_hyperlink(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _relationship_graph(
            relationship_type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink",
            target_mode=TargetMode.EXTERNAL,
            target_uri="https://evil.com/payload",
        )
        result = matcher.matches(graph, node_id)

        assert result is not None
        assert result.definition.id == self.RULE_ID
        assert result.definition.category is ThreatCategory.EXTERNAL_REFERENCE
        assert result.definition.severity is ThreatSeverity.LOW

    def test_does_not_fire_on_internal_hyperlink(self):
        """Internal hyperlinks should not match — both conditions must hold (AND)."""
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _relationship_graph(
            relationship_type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink",
            target_mode=TargetMode.INTERNAL,
        )
        assert matcher.matches(graph, node_id) is None

    def test_does_not_fire_on_external_non_hyperlink(self):
        """External image relationship should not match — relationship_type differs."""
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _relationship_graph(
            relationship_type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image",
            target_mode=TargetMode.EXTERNAL,
        )
        assert matcher.matches(graph, node_id) is None


class TestRelDivergentRep001:
    """REL-DIVERGENT-REP-001: Divergent Representation Attack."""

    RULE_ID = "REL-DIVERGENT-REP-001"

    def test_fires_on_malformed_relationship(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _relationship_graph(
            relationship_type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image",
            is_malformed_path=True,
        )
        result = matcher.matches(graph, node_id)

        assert result is not None
        assert result.definition.id == self.RULE_ID
        assert result.definition.category is ThreatCategory.SECURITY_METADATA
        assert result.definition.severity is ThreatSeverity.HIGH

    def test_fires_on_malformed_relationship_part(self):
        """The rule also applies to relationship_part nodes."""
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _relationship_part_graph(is_malformed_path=True)
        result = matcher.matches(graph, node_id)

        assert result is not None
        assert result.definition.id == self.RULE_ID

    def test_does_not_fire_on_clean_relationship(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _relationship_graph(
            relationship_type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image",
            is_malformed_path=False,
        )
        assert matcher.matches(graph, node_id) is None

    def test_does_not_fire_on_clean_relationship_part(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _relationship_part_graph(is_malformed_path=False)
        assert matcher.matches(graph, node_id) is None


# ═══════════════════════════════════════════════════════════════════════
# CONTENT TYPE RULE TESTS
# ═══════════════════════════════════════════════════════════════════════

class TestCtVbaProject001:
    """CT-VBA-PROJECT-001: VBA Macro Project."""

    RULE_ID = "CT-VBA-PROJECT-001"

    def test_fires_on_vba_content_type(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _content_type_graph(
            content_type_value="application/vnd.ms-office.vbaProject",
            part_name="word/vbaProject.bin",
        )
        result = matcher.matches(graph, node_id)

        assert result is not None
        assert result.definition.id == self.RULE_ID
        assert result.definition.category is ThreatCategory.MACRO
        assert result.definition.severity is ThreatSeverity.CRITICAL

    def test_does_not_fire_on_styles_content_type(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _content_type_graph(
            content_type_value="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml",
            part_name="word/styles.xml",
        )
        assert matcher.matches(graph, node_id) is None


class TestCtActivexBinary001:
    """CT-ACTIVEX-BINARY-001: ActiveX Binary Control."""

    RULE_ID = "CT-ACTIVEX-BINARY-001"

    def test_fires_on_activex_binary_content_type(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _content_type_graph(
            content_type_value="application/vnd.ms-office.activeX",
            part_name="word/activeX/activeX1.bin",
        )
        result = matcher.matches(graph, node_id)

        assert result is not None
        assert result.definition.id == self.RULE_ID
        assert result.definition.category is ThreatCategory.ACTIVEX
        assert result.definition.severity is ThreatSeverity.CRITICAL

    def test_does_not_fire_on_image_content_type(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _content_type_graph(
            content_type_value="image/png",
            part_name="word/media/image1.png",
        )
        assert matcher.matches(graph, node_id) is None


class TestCtActivexXml001:
    """CT-ACTIVEX-XML-001: ActiveX XML Definition."""

    RULE_ID = "CT-ACTIVEX-XML-001"

    def test_fires_on_activex_xml_content_type(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _content_type_graph(
            content_type_value="application/vnd.ms-office.activeX+xml",
            part_name="word/activeX/activeX1.xml",
        )
        result = matcher.matches(graph, node_id)

        assert result is not None
        assert result.definition.id == self.RULE_ID
        assert result.definition.severity is ThreatSeverity.HIGH

    def test_does_not_fire_on_non_activex_xml(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _content_type_graph(
            content_type_value="application/xml",
            part_name="word/document.xml",
        )
        assert matcher.matches(graph, node_id) is None


class TestCtActivexProperties001:
    """CT-ACTIVEX-PROPERTIES-001: ActiveX Property Store."""

    RULE_ID = "CT-ACTIVEX-PROPERTIES-001"

    def test_fires_on_activex_properties_content_type(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _content_type_graph(
            content_type_value="application/vnd.ms-office.activeX+xml-properties",
            part_name="word/activeX/activeXProps1.xml",
        )
        result = matcher.matches(graph, node_id)

        assert result is not None
        assert result.definition.id == self.RULE_ID

    def test_does_not_fire_on_unrelated_content_type(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _content_type_graph(
            content_type_value="application/vnd.ms-office.activeX",
            part_name="word/activeX/activeX1.bin",
        )
        assert matcher.matches(graph, node_id) is None


class TestCtDigitalSignatureOrigin001:
    """CT-DIGITAL-SIGNATURE-ORIGIN-001: Digital Signature Origin."""

    RULE_ID = "CT-DIGITAL-SIGNATURE-ORIGIN-001"

    def test_fires_on_digital_signature_origin(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _content_type_graph(
            content_type_value="application/vnd.openxmlformats-package.digital-signature-origin",
            part_name="_xmlsignatures/origin.sigs",
        )
        result = matcher.matches(graph, node_id)

        assert result is not None
        assert result.definition.id == self.RULE_ID
        assert result.definition.category is ThreatCategory.SECURITY_METADATA
        assert result.definition.severity is ThreatSeverity.LOW

    def test_does_not_fire_on_core_properties(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _content_type_graph(
            content_type_value="application/vnd.openxmlformats-package.core-properties+xml",
            part_name="docProps/core.xml",
        )
        assert matcher.matches(graph, node_id) is None


# ═══════════════════════════════════════════════════════════════════════

class TestRelOleExternal001:
    """REL-OLE-EXTERNAL-001: External OLE Object Reference (Follina / Remote Stager)."""

    RULE_ID = "REL-OLE-EXTERNAL-001"

    def test_fires_on_external_ole_relationship(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _relationship_graph(
            relationship_type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject",
            target_mode=TargetMode.EXTERNAL,
        )
        result = matcher.matches(graph, node_id)
        assert result is not None
        assert result.definition.id == self.RULE_ID
        assert result.definition.severity is ThreatSeverity.CRITICAL

    def test_does_not_fire_on_internal_ole_relationship(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _relationship_graph(
            relationship_type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject",
            target_mode=TargetMode.INTERNAL,
        )
        assert matcher.matches(graph, node_id) is None


class TestRelOleBinaryPayload001:
    """REL-OLE-BINARY-PAYLOAD-001: Binary OLE Object Payload (CVE-2017-11882)."""

    RULE_ID = "REL-OLE-BINARY-PAYLOAD-001"

    def test_fires_on_binary_ole_relationship(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _relationship_graph(
            relationship_type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject",
            target_uri="embeddings/oleObject1.bin",
        )
        result = matcher.matches(graph, node_id)
        assert result is not None
        assert result.definition.id == self.RULE_ID
        assert result.definition.severity is ThreatSeverity.CRITICAL

    def test_does_not_fire_on_spreadsheet_ole_relationship(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _relationship_graph(
            relationship_type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject",
            target_uri="embeddings/Microsoft_Excel_Sheet1.xlsx",
        )
        assert matcher.matches(graph, node_id) is None


class TestRelPackageExternal001:
    """REL-PACKAGE-EXTERNAL-001: External Package Reference."""

    RULE_ID = "REL-PACKAGE-EXTERNAL-001"

    def test_fires_on_external_package(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _relationship_graph(
            relationship_type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/package",
            target_mode=TargetMode.EXTERNAL,
        )
        result = matcher.matches(graph, node_id)
        assert result is not None
        assert result.definition.id == self.RULE_ID
        assert result.definition.severity is ThreatSeverity.CRITICAL

    def test_does_not_fire_on_internal_package(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _relationship_graph(
            relationship_type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/package",
            target_mode=TargetMode.INTERNAL,
        )
        assert matcher.matches(graph, node_id) is None


class TestRelPackageBinary001:
    """REL-PACKAGE-BINARY-001: Binary Embedded Package Payload."""

    RULE_ID = "REL-PACKAGE-BINARY-001"

    def test_fires_on_binary_package(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _relationship_graph(
            relationship_type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/package",
            target_uri="embeddings/package.bin",
        )
        result = matcher.matches(graph, node_id)
        assert result is not None
        assert result.definition.id == self.RULE_ID
        assert result.definition.severity is ThreatSeverity.CRITICAL

    def test_does_not_fire_on_safe_package(self):
        defn = _ALL_DEFINITIONS[self.RULE_ID]
        matcher = DeclarativeThreatMatcher(defn)
        graph, node_id = _relationship_graph(
            relationship_type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/package",
            target_uri="embeddings/document.docx",
        )
        assert matcher.matches(graph, node_id) is None


# COVERAGE ENFORCEMENT
# ═══════════════════════════════════════════════════════════════════════

# Every enabled rule in the database MUST have a test class above whose
# RULE_ID matches. If you add a new rule, add a test class for it.

_TESTED_RULE_IDS = frozenset({
    "REL-ACTIVEX-CONTROL-001",
    "REL-EXTERNAL-HYPERLINK-001",
    "REL-DIVERGENT-REP-001",
    "REL-OLE-EXTERNAL-001",
    "REL-OLE-BINARY-PAYLOAD-001",
    "REL-PACKAGE-EXTERNAL-001",
    "REL-PACKAGE-BINARY-001",
    "CT-VBA-PROJECT-001",
    "CT-ACTIVEX-BINARY-001",
    "CT-ACTIVEX-XML-001",
    "CT-ACTIVEX-PROPERTIES-001",
    "CT-DIGITAL-SIGNATURE-ORIGIN-001",
})


def test_rule_coverage_is_complete():
    """Assert that every enabled rule in the database has a per-rule test.

    If this test fails, a new rule was added to the JSON database without
    a corresponding test class in this module. Add a test class with a
    matching ``RULE_ID`` attribute.
    """
    enabled_ids = frozenset(_ALL_DEFINITIONS.keys())
    untested = enabled_ids - _TESTED_RULE_IDS
    assert untested == frozenset(), (
        f"The following enabled rule(s) have no per-rule test: {sorted(untested)}. "
        f"Add a test class for each in tests/test_detection_as_code.py."
    )


def test_no_stale_test_coverage():
    """Assert that every test class references a rule that still exists.

    If this test fails, a rule was removed or disabled from the database
    but its test class was not cleaned up.
    """
    enabled_ids = frozenset(_ALL_DEFINITIONS.keys())
    stale = _TESTED_RULE_IDS - enabled_ids
    assert stale == frozenset(), (
        f"The following rule(s) have tests but are no longer enabled: {sorted(stale)}. "
        f"Remove or update the corresponding test classes."
    )


# ═══════════════════════════════════════════════════════════════════════
# LOADER-LEVEL INTEGRITY TESTS
# ═══════════════════════════════════════════════════════════════════════

def test_all_database_files_load_without_error():
    """Full round-trip: load every database file through ThreatLoader."""
    loader = ThreatLoader()
    definitions = loader.load([RELATIONSHIP_THREATS_PATH, CONTENT_TYPE_THREATS_PATH])
    assert len(definitions) > 0, "ThreatLoader returned zero enabled definitions"


def test_all_definitions_produce_matchers():
    """Full round-trip: every loaded definition produces a matcher via factory."""
    loader = ThreatLoader()
    factory = ThreatMatcherFactory()
    definitions = loader.load([RELATIONSHIP_THREATS_PATH, CONTENT_TYPE_THREATS_PATH])
    registry = factory.create(definitions)

    # Verify at least one matcher exists for each node type that has rules.
    from core_engine.core.threats.enums import GraphNodeType
    relationship_matchers = registry.matchers_for(GraphNodeType.RELATIONSHIP)
    content_type_matchers = registry.matchers_for(GraphNodeType.CONTENT_TYPE)
    assert len(relationship_matchers) > 0, "No relationship matchers produced"
    assert len(content_type_matchers) > 0, "No content-type matchers produced"


def test_schema_version_is_supported():
    """Verify every database file declares a supported schema_version."""
    import json
    from core_engine.core.threats.threat_loader import _SUPPORTED_SCHEMA_VERSIONS

    for db_path in [RELATIONSHIP_THREATS_PATH, CONTENT_TYPE_THREATS_PATH]:
        with open(db_path, "r", encoding="utf-8") as f:
            doc = json.load(f)
        version = doc.get("schema_version", "")
        assert version in _SUPPORTED_SCHEMA_VERSIONS, (
            f"{db_path.name} declares schema_version '{version}', "
            f"which is not in {sorted(_SUPPORTED_SCHEMA_VERSIONS)}"
        )


def test_loader_rejects_unsupported_schema_version(tmp_path):
    """Verify the loader rejects a database with an unknown schema_version."""
    import json
    from core_engine.core.threats.threat_loader import ThreatLoaderError

    bad_db = tmp_path / "bad_version.json"
    bad_db.write_text(json.dumps({
        "schema_version": "99.0.0",
        "definitions": [{
            "id": "TEST-001",
            "name": "Test",
            "description": "Test",
            "category": "macro",
            "severity": "critical",
            "node_types": ["content_type"],
            "conditions": [{"field": "content_type", "operator": "equals", "value": "x"}],
            "enabled": True,
        }],
    }))

    loader = ThreatLoader()
    with pytest.raises(ThreatLoaderError, match="not supported"):
        loader.load([bad_db])
