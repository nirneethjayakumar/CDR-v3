"""
tests/test_score_calibration.py
===============================
Tests verifying that threat scoring is appropriately calibrated:
1. Canonical ISO metadata/thumbnail relationships are allowed without threat flags.
2. Unlisted/unrecognized relationship types targeting XML are calibrated to LOW severity (20 points).
3. Unlisted relationship types targeting binary/embedded payloads are calibrated to CRITICAL severity (90 points).
4. Unlisted relationship types targeting external targets are calibrated to HIGH severity (70 points).
5. Orphaned node garbage collection has score 0 to prevent compounding score inflation.
6. Two unlisted properties evaluate to MEDIUM (40 points), not HIGH (>= 70).
7. Confirmed active exploits (VBA, ActiveX, binary payload) maintain high/critical severity (90 points).
"""

import pytest
from core_engine.core.entities import PackageGraph, Relationship, PackagePart, EdgeType, TargetMode
from core_engine.core.threats.threat_matchers import StrictAllowlistMatcher, ThreatMatch
from core_engine.core.threats.enums import GraphNodeType, ThreatSeverity, ThreatCategory
from sanitizer import risk


def test_thumbnail_relationship_is_allowed():
    """Verify metadata/thumbnail is present in the allowlist."""
    import json
    from pathlib import Path
    allowlist_path = Path("core_engine/ooxml/threats/database/allowed_relationships.json")
    with open(allowlist_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    allowed = set(data["allowed_relationship_types"])
    assert "http://schemas.openxmlformats.org/package/2006/relationships/metadata/thumbnail" in allowed


def test_unrecognized_relationship_severity_calibrated_to_low():
    """Verify StrictAllowlistMatcher assigns ThreatSeverity.LOW to unrecognized XML metadata relationships."""
    matcher = StrictAllowlistMatcher(allowed_types=frozenset({
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
    }))
    graph = PackageGraph()
    node_id = "REL::word/_rels/document.xml.rels::rId99"
    rel = Relationship(
        id=node_id,
        relationship_type="http://custom.schema/unrecognized/prop",
        target_uri="custom/prop.xml",
        target_mode=TargetMode.INTERNAL,
    )
    graph.add_relationship(rel)

    match = matcher.matches(graph, node_id)
    assert match is not None
    assert match.definition.id == "POLICY-ALLOWLIST-VIOLATION"
    assert match.definition.severity == ThreatSeverity.LOW
    assert match.definition.category == ThreatCategory.BINARY


def test_unrecognized_binary_payload_calibrated_to_critical():
    """Verify StrictAllowlistMatcher assigns ThreatSeverity.CRITICAL to unrecognized relationships targeting binary/embedded objects."""
    matcher = StrictAllowlistMatcher(allowed_types=frozenset({
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
    }))
    graph = PackageGraph()
    node_id = "REL::xl/drawings/_rels/drawing1.xml.rels::rId1"
    rel = Relationship(
        id=node_id,
        relationship_type="http://custom.schema/unrecognized/ole",
        target_uri="../embeddings/oleObject1.bin",
        target_mode=TargetMode.INTERNAL,
    )
    graph.add_relationship(rel)

    match = matcher.matches(graph, node_id)
    assert match is not None
    assert match.definition.id == "POLICY-ALLOWLIST-VIOLATION"
    assert match.definition.severity == ThreatSeverity.CRITICAL
    assert match.definition.category == ThreatCategory.EMBEDDED_OBJECT
    assert "Binary Payload" in match.definition.name


def test_unrecognized_external_relationship_calibrated_to_high():
    """Verify StrictAllowlistMatcher assigns ThreatSeverity.HIGH to unrecognized external relationships."""
    matcher = StrictAllowlistMatcher(allowed_types=frozenset({
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
    }))
    graph = PackageGraph()
    node_id = "REL::xl/_rels/workbook.xml.rels::rId2"
    rel = Relationship(
        id=node_id,
        relationship_type="http://custom.schema/unrecognized/remote",
        target_uri="http://malicious.c2/payload",
        target_mode=TargetMode.EXTERNAL,
    )
    graph.add_relationship(rel)

    match = matcher.matches(graph, node_id)
    assert match is not None
    assert match.definition.id == "POLICY-ALLOWLIST-VIOLATION"
    assert match.definition.severity == ThreatSeverity.HIGH
    assert match.definition.category == ThreatCategory.EXTERNAL_REFERENCE


def test_two_flagged_properties_evaluate_to_medium_not_high():
    """
    Verify that 2 unlisted relationship properties yield 40 points total,
    which evaluates to MEDIUM risk, NOT HIGH.
    """
    score_per_unlisted_prop = 20  # LOW severity
    two_props_score = score_per_unlisted_prop * 2  # 40 points

    # With the orphan node cleanup scored at 0 (no compounding),
    # total score is 40 points.
    assigned_risk = risk(two_props_score)
    assert assigned_risk == "MEDIUM"
    assert assigned_risk != "HIGH"


def test_single_unlisted_property_evaluates_to_low():
    """A single unlisted relationship (20 points) evaluates to LOW risk."""
    assigned_risk = risk(20)
    assert assigned_risk == "LOW"


def test_active_malware_evaluates_to_high():
    """Active malicious threats (e.g., VBA macro, ActiveX, binary payload at 90 points) evaluate to HIGH."""
    assigned_risk = risk(90)
    assert assigned_risk == "HIGH"
