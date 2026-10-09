"""Immutable semantic transformation plans produced by the OOXML Engine."""

from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Iterator, Mapping, Optional, Tuple

from ..entities import GraphEdge
from ..exceptions import DuplicatePlanOperationError, ExecutionPlanError
from ..threats.enums import ThreatCategory
from ..threats.threat_matchers import ThreatMatch


class OperationType(Enum):
    """Canonical semantic transformations understood by a reconstruction plan."""

    REMOVE_NODE = "remove_node"
    REMOVE_EDGE = "remove_edge"
    REPLACE_NODE = "replace_node"
    PRESERVE_NODE = "preserve_node"
    REWRITE_METADATA = "rewrite_metadata"
    DISCONNECT_RELATIONSHIP = "disconnect_relationship"
    REWRITE_EDGE_TARGET = "rewrite_edge_target"


@dataclass(frozen=True)
class PlanOperation:
    """One fully justified, graph-level transformation decided by the Engine."""

    operation: OperationType
    target_node: str
    threat_matches: Tuple[ThreatMatch, ...]
    explanation: str
    edge: Optional[GraphEdge] = None
    metadata: Tuple[Tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if not self.target_node:
            raise ExecutionPlanError("Plan operations require a target node")
        if not self.threat_matches:
            raise ExecutionPlanError("Plan operations require threat-match evidence")
        if not self.explanation:
            raise ExecutionPlanError("Plan operations require an explanation")
        if self.operation in (OperationType.REMOVE_EDGE, OperationType.REWRITE_EDGE_TARGET) and self.edge is None:
            raise ExecutionPlanError("Edge-modifying operations require an edge")
        if self.operation not in (OperationType.REMOVE_EDGE, OperationType.REWRITE_EDGE_TARGET) and self.edge is not None:
            raise ExecutionPlanError("Only edge-modifying operations may include an edge")

    @property
    def metadata_view(self) -> Mapping[str, str]:
        """Return immutable operation metadata for Writer-specific interpretation."""
        return MappingProxyType(dict(self.metadata))

    def sort_key(self) -> Tuple[str, str, str, str, Tuple[Tuple[str, str], ...]]:
        """Return a stable key for deterministic plan ordering."""
        edge_key = "" if self.edge is None else f"{self.edge.from_node}|{self.edge.to_node}|{self.edge.edge_type.name}"
        return (self.operation.value, self.target_node, edge_key, self.explanation, self.metadata)


@dataclass(frozen=True)
class ExecutionPlan:
    """The immutable contract from Engine analysis to Writer reconstruction."""

    operations: Tuple[PlanOperation, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if tuple(sorted(self.operations, key=PlanOperation.sort_key)) != self.operations:
            raise ExecutionPlanError("ExecutionPlan operations must be in deterministic order")

    def __iter__(self) -> Iterator[PlanOperation]:
        return iter(self.operations)

    def operations_for_node(self, node_id: str) -> Tuple[PlanOperation, ...]:
        """Return all operations whose declared target is *node_id*."""
        return tuple(operation for operation in self.operations if operation.target_node == node_id)

    def operations_for_category(self, category: ThreatCategory) -> Tuple[PlanOperation, ...]:
        """Return operations supported by at least one match in *category*."""
        return tuple(
            operation for operation in self.operations
            if any(match.definition.category is category for match in operation.threat_matches)
        )

    def is_node_scheduled_for_removal(self, node_id: str) -> bool:
        """Return whether the plan explicitly removes *node_id*."""
        return any(
            operation.operation is OperationType.REMOVE_NODE and operation.target_node == node_id
            for operation in self.operations
        )

    def evidence_for_node(self, node_id: str) -> Tuple[ThreatMatch, ...]:
        """Return the complete ordered evidence trail for operations affecting *node_id*."""
        return tuple(
            match for operation in self.operations_for_node(node_id)
            for match in operation.threat_matches
        )


class ExecutionPlanBuilder:
    """Mutable construction helper owned by the Engine; built plans are immutable."""

    def __init__(self) -> None:
        self._operations: list[PlanOperation] = []
        self._operation_keys: set[Tuple[OperationType, str, Optional[GraphEdge], Tuple[Tuple[str, str], ...]]] = set()
        self._built = False

    def add(self, operation: PlanOperation) -> None:
        """Add one semantic operation, rejecting duplicates and post-build changes."""
        if self._built:
            raise ExecutionPlanError("Cannot add operations after the plan has been built")
        key = (operation.operation, operation.target_node, operation.edge, operation.metadata)
        if key in self._operation_keys:
            raise DuplicatePlanOperationError(f"Duplicate plan operation: {operation.operation.value} {operation.target_node}")
        self._operation_keys.add(key)
        self._operations.append(operation)

    def build(self) -> ExecutionPlan:
        """Freeze the accumulated operations into deterministic immutable order."""
        if self._built:
            raise ExecutionPlanError("ExecutionPlanBuilder can build only one plan")
        self._built = True
        return ExecutionPlan(tuple(sorted(self._operations, key=PlanOperation.sort_key)))
