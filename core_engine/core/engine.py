"""
engine.py
=========

Dependency-aware analysis engine for the OOXML Content Disarm and
Reconstruction (CDR) pipeline.

Pipeline position
-----------------
    OOXML Package -> Builder -> PackageGraph -> GraphValidator
        -> ThreatMatcherRegistry -> **Engine** -> ExecutionPlan -> Writer

This module is the compiler-style "middle end" of the pipeline. It never
touches XML, ZIP archives, or file bytes. It consumes an already-validated,
immutable ``PackageGraph`` plus a registry of declarative ``ThreatMatcher``
objects, and produces an immutable ``ExecutionPlan`` describing how the
Writer should reconstruct the package.

Internally, analysis is staged through one extra IR layer:

    PackageGraph -> ThreatMatches -> Dependency Closure
        -> GraphTransformation (internal IR) -> ExecutionPlan

``GraphTransformation`` is a private, immutable intermediate representation
that never leaves the Engine. Only after the dependency closure has fully
stabilized is it lowered into the public ``ExecutionPlan``.

Design invariants enforced throughout this module:

* The Engine never mutates ``PackageGraph``, its nodes, or its edges.
* The Engine contains zero threat-specific knowledge (no VBA/OLE/DDE/etc.
  logic). All threat knowledge lives in ``ThreatMatcher`` implementations.
* Dependency propagation is a pure function of graph structure and edge
  semantics defined in ``entities.EdgeType``, not of Office-specific rules.
* Analysis is deterministic: identical inputs always yield an identical
  ``GraphTransformation`` and therefore an identical ``ExecutionPlan``,
  regardless of dict/set iteration order.
* Traversal algorithms (BFS/fixed-point) are private implementation
  details, never part of the public interface.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import (
    Dict,
    FrozenSet,
    Iterable,
    Mapping,
    Optional,
    Tuple,
)

from core_engine.core.entities import EdgeType, GraphEdge, PackageGraph
from core_engine.core.threats.enums import GraphNodeType
from core_engine.core.threats.threat_matchers import ThreatMatch, ThreatMatcher
from core_engine.core.threats.threat_matcher_factory import ThreatMatcherRegistry
from core_engine.core.transformation.execution_plan import (
    ExecutionPlan,
    ExecutionPlanBuilder,
    OperationType,
    PlanOperation,
)

_REMOVABLE_EDGE_TYPES = frozenset(
    {
        EdgeType.RELATIONSHIP,
        EdgeType.INLINE_REFERENCE,
        EdgeType.CONTENT_TYPE,
    }
)


# ---------------------------------------------------------------------------
# Internal IR
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EvidenceBundle:
    """All ThreatMatch objects that justify acting on one graph node."""

    node_id: str
    matches: Tuple[ThreatMatch, ...]

    def merge(self, other: "EvidenceBundle") -> "EvidenceBundle":
        if self.node_id != other.node_id:
            raise ValueError(
                f"Cannot merge evidence for different nodes: "
                f"{self.node_id!r} vs {other.node_id!r}"
            )
        combined = _dedupe_matches((*self.matches, *other.matches))
        return EvidenceBundle(node_id=self.node_id, matches=combined)


def _dedupe_matches(matches: Iterable[ThreatMatch]) -> Tuple[ThreatMatch, ...]:
    """Deterministically dedupe and order matches by (definition.id, explanation)."""
    seen: Dict[Tuple[str, str], ThreatMatch] = {}
    for match in matches:
        key = (match.definition.id, match.explanation)
        seen.setdefault(key, match)
    return tuple(seen[key] for key in sorted(seen.keys()))


@dataclass(frozen=True)
class GraphTransformation:
    """Private, immutable IR describing a fully-closed graph rewrite."""

    remove_nodes: FrozenSet[str] = field(default_factory=frozenset)
    remove_edges: FrozenSet[GraphEdge] = field(default_factory=frozenset)
    rewrite_metadata: Mapping[str, Mapping[str, object]] = field(
        default_factory=dict
    )
    preserve: FrozenSet[str] = field(default_factory=frozenset)
    evidence: Mapping[str, EvidenceBundle] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------


class Engine:
    """Transforms semantic threat evidence into an immutable ExecutionPlan."""

    def __init__(
        self,
        matcher_registry: ThreatMatcherRegistry[GraphNodeType],
        plan_builder_factory: "type[ExecutionPlanBuilder] | None" = None,
        *,
        plan_builder_supplier=None,
        **kwargs
    ) -> None:
        self._matcher_registry = matcher_registry
        self.disable_gc = kwargs.get("disable_gc", False)
        if plan_builder_supplier is not None:
            self._plan_builder_supplier = plan_builder_supplier
        elif plan_builder_factory is not None:
            self._plan_builder_supplier = plan_builder_factory
        else:
            raise ValueError(
                "Engine requires a plan_builder_supplier (or "
                "plan_builder_factory) to construct ExecutionPlanBuilder "
                "instances."
            )

    def analyze(self, graph: PackageGraph) -> ExecutionPlan:
        """Analyze ``graph`` and return an immutable reconstruction plan."""
        threat_matches = self._evaluate_threats(graph)
        evidence_by_node = self._merge_evidence(threat_matches)
        transformation = self._compute_dependency_closure(graph, evidence_by_node)
        transformation = self._deduplicate(transformation)
        return self._lower_to_execution_plan(graph, transformation)

    def _evaluate_threats(self, graph: PackageGraph) -> Tuple[ThreatMatch, ...]:
        matches: list[ThreatMatch] = []
        for node_id in sorted(graph.node_ids()):
            node_type = _resolve_node_type(graph, node_id)
            if node_type is None:
                continue
            for matcher in self._matcher_registry.matchers_for(node_type):
                result = matcher.matches(graph, node_id)
                if result is not None:
                    matches.append(result)
        return tuple(matches)

    def _merge_evidence(
        self, matches: Tuple[ThreatMatch, ...]
    ) -> Dict[str, EvidenceBundle]:
        merged: Dict[str, EvidenceBundle] = {}
        for match in matches:
            bundle = EvidenceBundle(node_id=match.node_id, matches=(match,))
            if match.node_id in merged:
                merged[match.node_id] = merged[match.node_id].merge(bundle)
            else:
                merged[match.node_id] = bundle
        return merged

    def _compute_dependency_closure(
        self,
        graph: PackageGraph,
        evidence_by_node: Mapping[str, EvidenceBundle],
    ) -> GraphTransformation:
        """Compute the transitive closure of threat-driven removals.

        Convergence guarantees
        ----------------------
        * **Monotonicity**: The ``removed`` set only grows; nodes are never
          un-removed. Each node is dequeued at most once because re-entry
          is blocked by the ``if node_id in removed: continue`` guard.
        * **Bounded iteration**: The main loop processes at most |V| nodes
          (each node enters ``removed`` once). The GC reachability pass
          runs at most once, discovering orphans that re-seed the queue.
          Total work is therefore O(V + E).
        * **Determinism**: Queue seeding and dependent enumeration use
          ``sorted()`` throughout, ensuring identical inputs always
          produce identical ``GraphTransformation`` output regardless of
          dict/set iteration order.

        A ``ClosureConvergenceError`` is raised if the iteration count
        exceeds the graph's node count, which should be structurally
        impossible but guards against implementation regressions.
        """
        total_node_count = sum(1 for _ in graph.node_ids())
        # Upper bound: every node can be dequeued at most once from the
        # main BFS, plus every node can be discovered as orphaned at most
        # once by the GC pass.  We add a safety margin of 1 for the
        # package root, which is never removed.
        iteration_budget = (total_node_count * 2) + 1

        removed: set[str] = set()
        evidence: Dict[str, EvidenceBundle] = dict(evidence_by_node)

        queue: deque[str] = deque(sorted(evidence_by_node.keys()))
        queued: set[str] = set(queue)

        iterations = 0
        gc_executed = False

        while queue:
            node_id = queue.popleft()
            queued.discard(node_id)
            if node_id in removed:
                continue
            removed.add(node_id)

            iterations += 1
            if iterations > iteration_budget:
                raise ClosureConvergenceError(
                    f"Dependency closure exceeded iteration budget "
                    f"({iteration_budget}) after processing {len(removed)} "
                    f"of {total_node_count} nodes. This indicates a bug "
                    f"in the closure algorithm."
                )

            for dependent_id in sorted(self._removal_dependents(graph, node_id)):
                if dependent_id in removed:
                    continue
                _propagate_evidence(evidence, dependent_id, node_id)
                if dependent_id not in queued:
                    queue.append(dependent_id)
                    queued.add(dependent_id)

            if not queue and not self.disable_gc and not gc_executed:
                # GC pass: discover nodes orphaned by the closure.
                # This runs at most once — after the initial BFS drains.
                gc_executed = True

                reachable = {graph.package_root_node}
                reach_queue = deque([graph.package_root_node])
                while reach_queue:
                    curr = reach_queue.popleft()
                    if curr in removed:
                        continue
                    for edge in graph.get_outgoing_edges(curr):
                        if edge.to_node not in removed and edge.to_node not in reachable:
                            reachable.add(edge.to_node)
                            reach_queue.append(edge.to_node)

                for nid in sorted(graph.node_ids()):
                    # Content types and the package root are structurally independent or roots
                    if nid.startswith("CT::") or nid == graph.package_root_node or nid == "PDF::ROOT":
                        continue
                    if nid not in reachable and nid not in removed:
                        # Node is orphaned. Create synthetic evidence if none exists.
                        if nid not in evidence:
                            evidence[nid] = _synthetic_orphan_evidence(nid)

                        queue.append(nid)
                        queued.add(nid)

        remove_edges = self._dangling_edges(graph, removed)
        rewrite_metadata, preserve = self._resolve_boundary_nodes(
            graph, frozenset(removed)
        )

        rewrite_metadata = {
            node_id: updates
            for node_id, updates in rewrite_metadata.items()
            if node_id not in removed
        }

        final_evidence = {
            node_id: bundle
            for node_id, bundle in evidence.items()
            if node_id in removed or node_id in rewrite_metadata
        }

        return GraphTransformation(
            remove_nodes=frozenset(removed),
            remove_edges=frozenset(remove_edges),
            rewrite_metadata=dict(rewrite_metadata),
            preserve=frozenset(preserve - removed),
            evidence=final_evidence,
        )

    def _removal_dependents(
        self, graph: PackageGraph, node_id: str
    ) -> FrozenSet[str]:
        dependents: set[str] = set()
        dependents.update(self._structural_dependents(graph, node_id))
        dependents.update(self._referential_dependents(graph, node_id))
        return frozenset(dependents)

    @staticmethod
    def _structural_dependents(
        graph: PackageGraph, node_id: str
    ) -> FrozenSet[str]:
        """Nodes owned by ``node_id`` through outgoing ``STRUCTURAL`` edges."""
        dependents: set[str] = set()
        for edge in graph.get_outgoing_edges(node_id):
            if edge.edge_type is EdgeType.STRUCTURAL:
                dependents.add(edge.to_node)
        return frozenset(dependents)

    @staticmethod
    def _referential_dependents(
        graph: PackageGraph, node_id: str
    ) -> FrozenSet[str]:
        """Nodes invalidated when a referenced endpoint is removed."""
        dependents: set[str] = set()
        for edge in graph.get_incoming_edges(node_id):
            if edge.edge_type is EdgeType.RELATIONSHIP:
                dependents.add(edge.from_node)
            elif edge.edge_type is EdgeType.INLINE_REFERENCE:
                dependents.add(edge.from_node)
        for edge in graph.get_outgoing_edges(node_id):
            if edge.edge_type is EdgeType.CONTENT_TYPE:
                dependents.add(edge.to_node)
        return frozenset(dependents)

    @staticmethod
    def _dangling_edges(
        graph: PackageGraph, removed: set[str]
    ) -> FrozenSet[GraphEdge]:
        dangling: set[GraphEdge] = set()
        for edge in graph.edges:
            if edge.edge_type not in _REMOVABLE_EDGE_TYPES:
                continue
            if edge.from_node not in removed and edge.to_node not in removed:
                continue
            if edge.from_node in removed and edge.to_node in removed:
                continue
            dangling.add(edge)
        return frozenset(dangling)

    @staticmethod
    def _resolve_boundary_nodes(
        graph: PackageGraph, removed: FrozenSet[str]
    ) -> Tuple[Dict[str, Dict[str, object]], set[str]]:
        rewrite_metadata: Dict[str, Dict[str, object]] = {}
        preserve: set[str] = set()

        for node_id in sorted(removed):
            for edge in graph.get_incoming_edges(node_id):
                survivor_id = edge.from_node
                if survivor_id not in removed:
                    preserve.add(survivor_id)
            for edge in graph.get_outgoing_edges(node_id):
                survivor_id = edge.to_node
                if survivor_id not in removed:
                    preserve.add(survivor_id)

        return rewrite_metadata, preserve

    def _deduplicate(self, transformation: GraphTransformation) -> GraphTransformation:
        deduped_evidence = {
            node_id: EvidenceBundle(
                node_id=node_id, matches=_dedupe_matches(bundle.matches)
            )
            for node_id, bundle in sorted(transformation.evidence.items())
        }

        deduped_metadata = {
            node_id: {
                key: (
                    tuple(sorted(set(value)))
                    if isinstance(value, (tuple, list, set, frozenset))
                    else value
                )
                for key, value in sorted(updates.items())
            }
            for node_id, updates in sorted(transformation.rewrite_metadata.items())
        }

        return GraphTransformation(
            remove_nodes=transformation.remove_nodes,
            remove_edges=transformation.remove_edges,
            rewrite_metadata=deduped_metadata,
            preserve=transformation.preserve,
            evidence=deduped_evidence,
        )

    def _lower_to_execution_plan(
        self,
        graph: PackageGraph,
        transformation: GraphTransformation,
    ) -> ExecutionPlan:
        builder = self._plan_builder_supplier()

        for node_id in sorted(transformation.remove_nodes):
            builder.add(
                self._remove_node_operation(
                    node_id,
                    self._evidence_for_node(transformation, node_id),
                    _removal_metadata_for_node(graph, node_id),
                )
            )

        for edge in sorted(
            transformation.remove_edges,
            key=lambda item: (
                item.from_node,
                item.to_node,
                item.edge_type.name,
            ),
        ):
            builder.add(
                self._remove_edge_operation(
                    edge,
                    self._evidence_for_edge_removal(transformation, edge),
                    _removal_metadata_for_edge(graph, edge),
                )
            )

        for node_id in sorted(transformation.rewrite_metadata):
            builder.add(
                self._rewrite_metadata_operation(
                    node_id,
                    transformation.rewrite_metadata[node_id],
                    self._evidence_for_node(transformation, node_id),
                )
            )

        return builder.build()

    @staticmethod
    def _evidence_for_node(
        transformation: GraphTransformation,
        node_id: str,
    ) -> Tuple[ThreatMatch, ...]:
        bundle = transformation.evidence.get(node_id)
        if bundle is None or not bundle.matches:
            raise ExecutionPlanEvidenceError(
                f"Node {node_id!r} has no threat-match evidence after closure"
            )
        return bundle.matches

    def _evidence_for_edge_removal(
        self,
        transformation: GraphTransformation,
        edge: GraphEdge,
    ) -> Tuple[ThreatMatch, ...]:
        source_bundle = transformation.evidence.get(edge.from_node)
        target_bundle = transformation.evidence.get(edge.to_node)
        combined: Tuple[ThreatMatch, ...] = (
            *(source_bundle.matches if source_bundle is not None else ()),
            *(target_bundle.matches if target_bundle is not None else ()),
        )
        deduped = _dedupe_matches(combined)
        if not deduped:
            raise ExecutionPlanEvidenceError(
                f"Edge {edge.from_node!r} -> {edge.to_node!r} has no "
                f"threat-match evidence after closure"
            )
        return deduped

    @staticmethod
    def _remove_node_operation(
        node_id: str,
        evidence: Tuple[ThreatMatch, ...],
        metadata: Tuple[Tuple[str, str], ...],
    ) -> PlanOperation:
        return PlanOperation(
            operation=OperationType.REMOVE_NODE,
            target_node=node_id,
            threat_matches=evidence,
            explanation="Removed because threat matchers identified malicious content.",
            metadata=metadata,
        )

    @staticmethod
    def _remove_edge_operation(
        edge: GraphEdge,
        evidence: Tuple[ThreatMatch, ...],
        metadata: Tuple[Tuple[str, str], ...],
    ) -> PlanOperation:
        return PlanOperation(
            operation=OperationType.REMOVE_EDGE,
            target_node=edge.from_node,
            threat_matches=evidence,
            explanation="Removed because dependency closure eliminated one endpoint.",
            edge=edge,
            metadata=metadata,
        )

    @staticmethod
    def _rewrite_metadata_operation(
        node_id: str,
        metadata: Mapping[str, object],
        evidence: Tuple[ThreatMatch, ...],
    ) -> PlanOperation:
        string_metadata = tuple(
            sorted(
                (key, str(value))
                for key, value in metadata.items()
                if isinstance(value, (str, int, float, bool))
            )
        )
        return PlanOperation(
            operation=OperationType.REWRITE_METADATA,
            target_node=node_id,
            threat_matches=evidence,
            explanation="Metadata rewritten after dependency closure.",
            metadata=string_metadata,
        )


class ExecutionPlanEvidenceError(RuntimeError):
    """Raised when lowering cannot satisfy ExecutionPlan evidence invariants."""


class ClosureConvergenceError(RuntimeError):
    """Raised when the dependency closure exceeds its iteration budget.

    This should be structurally impossible given the monotonicity
    invariant (the ``removed`` set only grows, each node enters it at
    most once). Its presence serves as a runtime guard against
    implementation regressions that could introduce infinite loops.
    """


def _resolve_node_type(
    graph: PackageGraph,
    node_id: str,
) -> Optional[GraphNodeType]:
    if node_id == graph.package_root_node:
        return GraphNodeType.PACKAGE_ROOT
    if node_id in graph.parts:
        return GraphNodeType.PACKAGE_PART
    if node_id in graph.relationship_parts:
        return GraphNodeType.RELATIONSHIP_PART
    if node_id in graph.relationships:
        return GraphNodeType.RELATIONSHIP
    if node_id in graph.content_types:
        return GraphNodeType.CONTENT_TYPE
    if node_id in graph.inline_references:
        return GraphNodeType.INLINE_REFERENCE
        
    if node_id in graph.generic_nodes:
        node_data = graph.generic_nodes[node_id]
        if isinstance(node_data, dict) and "type" in node_data:
            try:
                return GraphNodeType(node_data["type"])
            except ValueError:
                pass
                
    return None


def _synthetic_orphan_evidence(node_id: str) -> EvidenceBundle:
    """Create synthetic threat evidence for a node orphaned by the GC pass."""
    from core_engine.core.threats.threat_matchers import ThreatMatch
    from core_engine.core.threats.threat_definition import ThreatDefinition, ThreatCondition
    from core_engine.core.threats.enums import (
        ThreatCategory, ThreatSeverity, GraphNodeType, ConditionOperator,
    )

    dummy_condition = ThreatCondition(
        field="id", operator=ConditionOperator.EQUALS, value=node_id,
    )
    synthetic_def = ThreatDefinition(
        id="POLICY-ORPHAN-NODE",
        name="Orphaned Node Cleanup",
        description=f"Node {node_id} was disconnected from the document root.",
        category=ThreatCategory.BINARY,
        severity=ThreatSeverity.LOW,
        node_types=frozenset({GraphNodeType.PACKAGE_PART}),
        conditions=(dummy_condition,),
        enabled=True,
    )
    match = ThreatMatch(synthetic_def, node_id, synthetic_def.description)
    return EvidenceBundle(node_id=node_id, matches=(match,))


def _propagate_evidence(
    evidence: Dict[str, EvidenceBundle],
    target_id: str,
    source_id: str,
) -> None:
    source_bundle = evidence.get(source_id)
    if source_bundle is None or not source_bundle.matches:
        return
    propagated = EvidenceBundle(
        node_id=target_id,
        matches=source_bundle.matches,
    )
    if target_id in evidence:
        evidence[target_id] = evidence[target_id].merge(propagated)
    else:
        evidence[target_id] = propagated


def _removal_metadata_for_node(
    graph: PackageGraph,
    node_id: str,
) -> Tuple[Tuple[str, str], ...]:
    if node_id in graph.inline_references:
        inline = graph.inline_references[node_id]
        return (
            ("source_part", inline.source_part),
            ("relationship_id", inline.relationship_id),
        )
    return ()


def _removal_metadata_for_edge(
    graph: PackageGraph,
    edge: GraphEdge,
) -> Tuple[Tuple[str, str], ...]:
    if edge.edge_type is EdgeType.INLINE_REFERENCE:
        return _removal_metadata_for_node(graph, edge.from_node)
    return ()


__all__ = [
    "ClosureConvergenceError",
    "EvidenceBundle",
    "ExecutionPlanEvidenceError",
    "GraphTransformation",
    "Engine",
]
