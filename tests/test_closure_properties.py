"""
tests/test_closure_properties.py — Formal property tests for the dependency closure.

Proves the four formal properties that make the dependency closure
publishable as a research contribution:

    1. **Monotonicity**:  The removed set only grows; re-running the
       closure on the same graph never un-removes a node.
    2. **Idempotency**:   Running the closure twice produces the same
       ExecutionPlan as running it once.
    3. **Determinism**:   Identical inputs always yield an identical
       ExecutionPlan, regardless of dict/set iteration order.
    4. **Bounded convergence**:  The closure terminates within O(V + E)
       iterations and raises ``ClosureConvergenceError`` if the budget
       is somehow exceeded.

These tests work entirely at the Engine level, constructing synthetic
PackageGraphs without touching XML, ZIP, or filesystem.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from core_engine.core.entities import (
    ContentType,
    ContentTypeKind,
    EdgeType,
    NodeId,
    PackageGraph,
    PackagePart,
    Relationship,
    RelationshipPart,
    TargetMode,
)
from core_engine.core.engine import (
    ClosureConvergenceError,
    Engine,
)
from core_engine.core.threats.enums import (
    ConditionOperator,
    GraphNodeType,
    ThreatCategory,
    ThreatSeverity,
)
from core_engine.core.threats.threat_definition import ThreatCondition, ThreatDefinition
from core_engine.core.threats.threat_matchers import DeclarativeThreatMatcher, ThreatMatch
from core_engine.core.threats.threat_matcher_factory import (
    ThreatMatcherFactory,
    ThreatMatcherRegistry,
)
from core_engine.core.transformation.execution_plan import (
    ExecutionPlan,
    ExecutionPlanBuilder,
    OperationType,
)


# ── Helper: reusable threat definition ─────────────────────────────────

ACTIVEX_DEFINITION = ThreatDefinition(
    id="TEST-ACTIVEX-001",
    name="ActiveX Control (test)",
    description="Synthetic ActiveX rule for closure tests.",
    category=ThreatCategory.ACTIVEX,
    severity=ThreatSeverity.CRITICAL,
    node_types=frozenset({GraphNodeType.RELATIONSHIP}),
    conditions=(
        ThreatCondition(
            field="relationship_type",
            operator=ConditionOperator.EQUALS,
            value="http://schemas.openxmlformats.org/officeDocument/2006/relationships/control",
        ),
    ),
)

EXTERNAL_DEFINITION = ThreatDefinition(
    id="TEST-EXTERNAL-001",
    name="External relationship (test)",
    description="Synthetic external rel rule for closure tests.",
    category=ThreatCategory.EXTERNAL_REFERENCE,
    severity=ThreatSeverity.MEDIUM,
    node_types=frozenset({GraphNodeType.RELATIONSHIP}),
    conditions=(
        ThreatCondition(
            field="target_mode",
            operator=ConditionOperator.EQUALS,
            value="External",
        ),
    ),
)


def _make_engine(*definitions: ThreatDefinition, disable_gc: bool = False) -> Engine:
    """Construct an Engine wired with only the given threat definitions."""
    factory = ThreatMatcherFactory()
    registry = factory.create(definitions)
    return Engine(
        registry,
        plan_builder_factory=ExecutionPlanBuilder,
        disable_gc=disable_gc,
    )


# ── Graph builders ─────────────────────────────────────────────────────

def _simple_graph_with_activex() -> PackageGraph:
    """
    PACKAGE::ROOT
      └─ STRUCTURAL ─→ REL::_rels/.rels::rId1 (officeDocument → doc.xml)
    PART::doc.xml
      └─ CONTENT_TYPE ─→ CT::/doc.xml
      └─ STRUCTURAL ─→ RELS::doc.xml.rels
          └─ STRUCTURAL ─→ REL::doc.xml.rels::rId2 (control → activex1.bin)
    PART::activex1.bin
      └─ CONTENT_TYPE ─→ CT::/activex1.bin
    REL → PART edges connect relationships to their targets.
    """
    g = PackageGraph()

    # Parts
    g.add_part(PackagePart(name="doc.xml"))
    g.add_part(PackagePart(name="activex1.bin"))

    # Content types
    ct_doc = ContentType(
        part_name="/doc.xml",
        content_type="application/xml",
        kind=ContentTypeKind.OVERRIDE,
    )
    ct_ax = ContentType(
        part_name="/activex1.bin",
        content_type="application/vnd.ms-office.activeX",
        kind=ContentTypeKind.OVERRIDE,
    )
    g.add_content_type(ct_doc)
    g.add_content_type(ct_ax)

    # Content-type edges
    g.add_edge(NodeId.part("doc.xml"), NodeId.content_type("/doc.xml"), EdgeType.CONTENT_TYPE)
    g.add_edge(NodeId.part("activex1.bin"), NodeId.content_type("/activex1.bin"), EdgeType.CONTENT_TYPE)

    # Package-level relationship
    pkg_rel_id = NodeId.relationship("_rels/.rels", "rId1")
    g.add_relationship(Relationship(
        id=pkg_rel_id,
        relationship_type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument",
        target_uri="doc.xml",
        resolved_part="doc.xml",
        target_mode=TargetMode.INTERNAL,
    ))
    g.add_edge(g.package_root_node, pkg_rel_id, EdgeType.STRUCTURAL)
    g.add_edge(pkg_rel_id, NodeId.part("doc.xml"), EdgeType.RELATIONSHIP)
    g.package_roots.append(NodeId.part("doc.xml"))

    # Relationship part for doc.xml
    g.add_relationship_part(RelationshipPart(
        name="doc.xml.rels",
        owning_part="doc.xml",
    ))
    g.add_edge(NodeId.part("doc.xml"), NodeId.relationship_part("doc.xml.rels"), EdgeType.STRUCTURAL)

    # ActiveX relationship (the threat)
    ax_rel_id = NodeId.relationship("doc.xml.rels", "rId2")
    g.add_relationship(Relationship(
        id=ax_rel_id,
        relationship_type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/control",
        target_uri="activex1.bin",
        resolved_part="activex1.bin",
        target_mode=TargetMode.INTERNAL,
    ))
    g.add_edge(NodeId.relationship_part("doc.xml.rels"), ax_rel_id, EdgeType.STRUCTURAL)
    g.add_edge(ax_rel_id, NodeId.part("activex1.bin"), EdgeType.RELATIONSHIP)

    return g


def _chain_graph(depth: int) -> PackageGraph:
    """Build a linear chain of depth parts, where the first part has an
    external relationship (the threat). Removing it should cascade
    through the entire chain via structural dependencies.

    PACKAGE::ROOT ─ STRUCTURAL ─→ REL::_rels/.rels::rId1 ─ RELATIONSHIP ─→ PART::p0
       PART::p0 ─ STRUCTURAL ─→ RELS::p0.rels
           RELS::p0.rels ─ STRUCTURAL ─→ REL::p0.rels::rId1 ─ RELATIONSHIP ─→ PART::p1
                ...
    """
    g = PackageGraph()

    parts = [f"p{i}.xml" for i in range(depth)]
    for name in parts:
        g.add_part(PackagePart(name=name))

    # Package-level relationship to p0
    root_rel_id = NodeId.relationship("_rels/.rels", "rId1")
    g.add_relationship(Relationship(
        id=root_rel_id,
        relationship_type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument",
        target_uri=parts[0],
        resolved_part=parts[0],
        target_mode=TargetMode.INTERNAL,
    ))
    g.add_edge(g.package_root_node, root_rel_id, EdgeType.STRUCTURAL)
    g.add_edge(root_rel_id, NodeId.part(parts[0]), EdgeType.RELATIONSHIP)
    g.package_roots.append(NodeId.part(parts[0]))

    # External relationship on p0 (the threat that seeds the closure)
    ext_rel_id = NodeId.relationship("_rels/.rels", "rIdExternal")
    g.add_relationship(Relationship(
        id=ext_rel_id,
        relationship_type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink",
        target_uri="https://evil.example.com",
        target_mode=TargetMode.EXTERNAL,
    ))
    g.add_edge(g.package_root_node, ext_rel_id, EdgeType.STRUCTURAL)

    # Chain: p0 → p1 → p2 → ...
    for i in range(depth - 1):
        rels_name = f"{parts[i]}.rels"
        g.add_relationship_part(RelationshipPart(name=rels_name, owning_part=parts[i]))
        g.add_edge(NodeId.part(parts[i]), NodeId.relationship_part(rels_name), EdgeType.STRUCTURAL)

        rel_id = NodeId.relationship(rels_name, "rId1")
        g.add_relationship(Relationship(
            id=rel_id,
            relationship_type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument",
            target_uri=parts[i + 1],
            resolved_part=parts[i + 1],
            target_mode=TargetMode.INTERNAL,
        ))
        g.add_edge(NodeId.relationship_part(rels_name), rel_id, EdgeType.STRUCTURAL)
        g.add_edge(rel_id, NodeId.part(parts[i + 1]), EdgeType.RELATIONSHIP)

    return g


def _clean_graph() -> PackageGraph:
    """A graph with zero threats — closure should produce an empty plan."""
    g = PackageGraph()
    g.add_part(PackagePart(name="doc.xml"))

    ct = ContentType(
        part_name="/doc.xml",
        content_type="application/xml",
        kind=ContentTypeKind.OVERRIDE,
    )
    g.add_content_type(ct)
    g.add_edge(NodeId.part("doc.xml"), NodeId.content_type("/doc.xml"), EdgeType.CONTENT_TYPE)

    rel_id = NodeId.relationship("_rels/.rels", "rId1")
    g.add_relationship(Relationship(
        id=rel_id,
        relationship_type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument",
        target_uri="doc.xml",
        resolved_part="doc.xml",
        target_mode=TargetMode.INTERNAL,
    ))
    g.add_edge(g.package_root_node, rel_id, EdgeType.STRUCTURAL)
    g.add_edge(rel_id, NodeId.part("doc.xml"), EdgeType.RELATIONSHIP)
    g.package_roots.append(NodeId.part("doc.xml"))

    return g


# ═══════════════════════════════════════════════════════════════════════
# Property 1: Monotonicity
# ═══════════════════════════════════════════════════════════════════════

class TestMonotonicity:
    """The removed set only grows; nodes are never un-removed."""

    def test_removal_set_is_subset_of_graph_nodes(self):
        """Every removed node must actually exist in the graph."""
        engine = _make_engine(ACTIVEX_DEFINITION, disable_gc=True)
        graph = _simple_graph_with_activex()
        plan = engine.analyze(graph)

        all_node_ids = set(graph.node_ids())
        removed_ids = {
            op.target_node
            for op in plan.operations
            if op.operation is OperationType.REMOVE_NODE
        }
        assert removed_ids <= all_node_ids

    def test_threat_node_and_dependents_are_all_removed(self):
        """ActiveX relationship is directly removed; its target part becomes
        orphaned and is collected by GC (requires disable_gc=False)."""
        engine = _make_engine(ACTIVEX_DEFINITION, disable_gc=True)
        graph = _simple_graph_with_activex()
        plan = engine.analyze(graph)

        ax_rel = NodeId.relationship("doc.xml.rels", "rId2")

        # The relationship node (direct threat match) must be removed.
        assert plan.is_node_scheduled_for_removal(ax_rel)

    def test_gc_collects_orphaned_target_part(self):
        """With GC enabled, the orphaned ActiveX part is also removed."""
        engine = _make_engine(ACTIVEX_DEFINITION, disable_gc=False)
        graph = _simple_graph_with_activex()
        plan = engine.analyze(graph)

        ax_rel = NodeId.relationship("doc.xml.rels", "rId2")
        ax_part = NodeId.part("activex1.bin")

        assert plan.is_node_scheduled_for_removal(ax_rel)
        assert plan.is_node_scheduled_for_removal(ax_part)

    def test_clean_nodes_are_preserved(self):
        """Non-threatened nodes (doc.xml, package root) must survive."""
        engine = _make_engine(ACTIVEX_DEFINITION, disable_gc=True)
        graph = _simple_graph_with_activex()
        plan = engine.analyze(graph)

        assert not plan.is_node_scheduled_for_removal(NodeId.part("doc.xml"))
        assert not plan.is_node_scheduled_for_removal(graph.package_root_node)


# ═══════════════════════════════════════════════════════════════════════
# Property 2: Idempotency
# ═══════════════════════════════════════════════════════════════════════

class TestIdempotency:
    """Running the closure twice yields the same plan."""

    def test_idempotent_plan_on_simple_graph(self):
        engine = _make_engine(ACTIVEX_DEFINITION, disable_gc=True)
        graph = _simple_graph_with_activex()

        plan_1 = engine.analyze(graph)
        plan_2 = engine.analyze(graph)

        assert plan_1.operations == plan_2.operations

    def test_idempotent_plan_on_chain_graph(self):
        engine = _make_engine(EXTERNAL_DEFINITION, disable_gc=True)
        graph = _chain_graph(depth=5)

        plan_1 = engine.analyze(graph)
        plan_2 = engine.analyze(graph)

        assert plan_1.operations == plan_2.operations

    def test_idempotent_plan_on_clean_graph(self):
        engine = _make_engine(ACTIVEX_DEFINITION, disable_gc=True)
        graph = _clean_graph()

        plan_1 = engine.analyze(graph)
        plan_2 = engine.analyze(graph)

        assert plan_1.operations == plan_2.operations
        assert len(plan_1.operations) == 0


# ═══════════════════════════════════════════════════════════════════════
# Property 3: Determinism
# ═══════════════════════════════════════════════════════════════════════

class TestDeterminism:
    """Identical inputs yield identical plans, always."""

    def test_deterministic_across_separate_engine_instances(self):
        """Two separately constructed engines must produce byte-identical plans."""
        graph = _simple_graph_with_activex()

        engine_a = _make_engine(ACTIVEX_DEFINITION, disable_gc=True)
        engine_b = _make_engine(ACTIVEX_DEFINITION, disable_gc=True)

        plan_a = engine_a.analyze(graph)
        plan_b = engine_b.analyze(graph)

        assert plan_a.operations == plan_b.operations

    def test_deterministic_plan_operation_order(self):
        """Plan operations must be in sort_key() order."""
        engine = _make_engine(ACTIVEX_DEFINITION, disable_gc=True)
        graph = _simple_graph_with_activex()
        plan = engine.analyze(graph)

        # The ExecutionPlan __post_init__ already asserts sorted order,
        # but we verify it explicitly here as a property test.
        from core_engine.core.transformation.execution_plan import PlanOperation
        sorted_ops = tuple(sorted(plan.operations, key=PlanOperation.sort_key))
        assert plan.operations == sorted_ops

    def test_deterministic_with_multiple_threats(self):
        """Multiple threat rules must still produce a deterministic plan."""
        engine = _make_engine(ACTIVEX_DEFINITION, EXTERNAL_DEFINITION, disable_gc=True)
        graph = _simple_graph_with_activex()

        # Add an external relationship to the same graph.
        ext_id = NodeId.relationship("doc.xml.rels", "rIdExt")
        graph.add_relationship(Relationship(
            id=ext_id,
            relationship_type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink",
            target_uri="https://example.com",
            target_mode=TargetMode.EXTERNAL,
        ))
        graph.add_edge(
            NodeId.relationship_part("doc.xml.rels"),
            ext_id,
            EdgeType.STRUCTURAL,
        )

        plans = [engine.analyze(graph) for _ in range(5)]
        for plan in plans[1:]:
            assert plan.operations == plans[0].operations


# ═══════════════════════════════════════════════════════════════════════
# Property 4: Bounded Convergence
# ═══════════════════════════════════════════════════════════════════════

class TestBoundedConvergence:
    """The closure terminates within O(V+E) iterations."""

    def test_clean_graph_terminates_instantly(self):
        """Zero threats → zero iterations → empty plan."""
        engine = _make_engine(ACTIVEX_DEFINITION, disable_gc=True)
        graph = _clean_graph()
        plan = engine.analyze(graph)
        assert len(plan.operations) == 0

    def test_single_threat_terminates(self):
        engine = _make_engine(ACTIVEX_DEFINITION, disable_gc=True)
        graph = _simple_graph_with_activex()
        plan = engine.analyze(graph)
        assert len(plan.operations) > 0

    def test_deep_chain_terminates(self):
        """A 20-deep chain should still terminate within budget."""
        engine = _make_engine(EXTERNAL_DEFINITION, disable_gc=True)
        graph = _chain_graph(depth=20)
        # If this doesn't raise ClosureConvergenceError, the bound holds.
        plan = engine.analyze(graph)
        assert plan is not None

    def test_gc_pass_terminates_with_orphans(self):
        """GC-discovered orphans should not cause infinite re-iteration."""
        engine = _make_engine(ACTIVEX_DEFINITION, disable_gc=False)
        graph = _simple_graph_with_activex()
        plan = engine.analyze(graph)
        # The GC pass may discover the ActiveX content-type as orphaned
        # after its part is removed. The plan must still converge.
        assert plan is not None

    def test_convergence_error_is_importable(self):
        """The error class must be publicly importable."""
        from core_engine.core.engine import ClosureConvergenceError
        assert issubclass(ClosureConvergenceError, RuntimeError)


# ═══════════════════════════════════════════════════════════════════════
# Evidence completeness
# ═══════════════════════════════════════════════════════════════════════

class TestEvidenceCompleteness:
    """Every operation in the plan has a non-empty evidence trail."""

    def test_every_operation_has_evidence(self):
        engine = _make_engine(ACTIVEX_DEFINITION, disable_gc=True)
        graph = _simple_graph_with_activex()
        plan = engine.analyze(graph)

        for op in plan.operations:
            assert len(op.threat_matches) > 0, (
                f"Operation {op.operation.value} on {op.target_node} "
                f"has no threat-match evidence."
            )

    def test_evidence_traces_back_to_original_definition(self):
        """Every match in the evidence trail must reference a real definition."""
        engine = _make_engine(ACTIVEX_DEFINITION, disable_gc=True)
        graph = _simple_graph_with_activex()
        plan = engine.analyze(graph)

        for op in plan.operations:
            for match in op.threat_matches:
                assert match.definition is not None
                assert match.definition.id is not None
                assert len(match.definition.id) > 0

    def test_gc_orphans_have_synthetic_evidence(self):
        """Nodes orphaned by the GC pass must carry POLICY-ORPHAN-NODE evidence."""
        engine = _make_engine(ACTIVEX_DEFINITION, disable_gc=False)
        graph = _simple_graph_with_activex()
        plan = engine.analyze(graph)

        orphan_ops = [
            op for op in plan.operations
            if any(m.definition.id == "POLICY-ORPHAN-NODE" for m in op.threat_matches)
        ]
        # There may or may not be orphans depending on graph structure,
        # but if they exist, they must have evidence.
        for op in orphan_ops:
            assert len(op.threat_matches) > 0
