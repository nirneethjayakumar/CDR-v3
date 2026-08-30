"""Intermediate-representation entities and graph container for OOXML packages."""
"""
OOXML Intermediate Representation (IR)

This module defines the immutable graph representation used throughout the
dependency-aware CDR pipeline.

Responsibilities:
- Represent the OOXML package structure.
- Store graph connectivity.
- Provide efficient graph traversal.

This module intentionally performs no parsing, validation, sanitization,
or reconstruction.

The Builder constructs this graph.
The Engine analyzes it.
The Writer consumes the resulting ExecutionPlan.
"""




from dataclasses import dataclass
from enum import Enum, auto
from typing import Any, Dict, Iterable, List, Optional
from core_engine.core.exceptions import DuplicateEdgeError, DuplicateNodeError, GraphError


class EdgeType(Enum):
    STRUCTURAL = auto()
    RELATIONSHIP = auto()
    INLINE_REFERENCE = auto()
    CONTENT_TYPE = auto()
    PDF_REFERENCE = auto()


class TargetMode(Enum):
    INTERNAL = "Internal"
    EXTERNAL = "External"


class ContentTypeKind(Enum):
    DEFAULT = "Default"
    OVERRIDE = "Override"


class NodeId:
    """Canonical graph node identities used by the OOXML intermediate representation."""

    PACKAGE_ROOT = "PACKAGE::ROOT"

    @staticmethod
    def part(name: str) -> str:
        return f"PART::{name}"

    @staticmethod
    def relationship_part(name: str) -> str:
        return f"RELS::{name}"

    @staticmethod
    def relationship(rels_name: str, relationship_id: str) -> str:
        return f"REL::{rels_name}::{relationship_id}"

    @staticmethod
    def inline_reference(source_part: str, ordinal: int) -> str:
        return f"INLINE::{source_part}::{ordinal}"

    @staticmethod
    def default_content_type(extension: str) -> str:
        return f"CT::DEFAULT::{extension}"

    @staticmethod
    def content_type(part_name: str) -> str:
        return f"CT::{part_name}"


@dataclass(frozen=True)
class PackagePart:
    name: str


@dataclass(frozen=True)
class RelationshipPart:
    name: str
    owning_part: str
    is_malformed_path: bool = False


@dataclass(frozen=True)
class Relationship:
    id: str
    relationship_type: str
    target_uri: str
    resolved_part: Optional[str] = None
    target_mode: TargetMode = TargetMode.INTERNAL
    is_malformed_path: bool = False


@dataclass(frozen=True)
class ContentType:
    part_name: Optional[str]
    content_type: str
    kind: ContentTypeKind
    extension: Optional[str] = None


@dataclass(frozen=True)
class InlineReference:
    id: str
    source_part: str
    relationship_id: str
    container_element: str


@dataclass(frozen=True)
class GraphEdge:
    from_node: str
    to_node: str
    edge_type: EdgeType


class PackageGraph:
    """The OOXML package intermediate representation and its adjacency indexes."""

    package_root_node = NodeId.PACKAGE_ROOT

    def __init__(self):
        self.parts: Dict[str, PackagePart] = {}
        self.relationship_parts: Dict[str, RelationshipPart] = {}
        self.relationships: Dict[str, Relationship] = {}
        self.content_types: Dict[str, ContentType] = {}
        self.inline_references: Dict[str, InlineReference] = {}
        self.generic_nodes: Dict[str, Any] = {}
        self.edges: List[GraphEdge] = []
        self.package_roots: List[str] = []
        self._incoming_edges: Dict[str, List[GraphEdge]] = {}
        self._outgoing_edges: Dict[str, List[GraphEdge]] = {}
        self._edge_keys = set()

    def add_part(self, part: PackagePart):
        node_id = NodeId.part(part.name)
        if node_id in self.parts:
            raise DuplicateNodeError(f"Duplicate package part node: {node_id}")
        self.parts[node_id] = part

    def add_relationship_part(self, rel_part: RelationshipPart):
        node_id = NodeId.relationship_part(rel_part.name)
        if node_id in self.relationship_parts:
            raise DuplicateNodeError(f"Duplicate relationship part node: {node_id}")
        self.relationship_parts[node_id] = rel_part

    def add_relationship(self, relationship: Relationship):
        if relationship.id in self.relationships:
            raise DuplicateNodeError(f"Duplicate relationship node: {relationship.id}")
        self.relationships[relationship.id] = relationship

    def add_content_type(self, content_type: ContentType):
        node_id = (NodeId.default_content_type(content_type.extension)
                   if content_type.kind is ContentTypeKind.DEFAULT
                   else NodeId.content_type(content_type.part_name))
        if node_id in self.content_types:
            raise DuplicateNodeError(f"Duplicate content type node: {node_id}")
        self.content_types[node_id] = content_type

    def add_inline_reference(self, inline_ref: InlineReference):
        if inline_ref.id in self.inline_references:
            raise DuplicateNodeError(f"Duplicate inline reference node: {inline_ref.id}")
        self.inline_references[inline_ref.id] = inline_ref

    def add_generic_node(self, node_id: str, node: Any):
        if node_id in self.generic_nodes:
            raise DuplicateNodeError(f"Duplicate generic node: {node_id}")
        self.generic_nodes[node_id] = node

    def add_edge(self, from_node: str, to_node: str, edge_type: EdgeType):
        edge_key = (from_node, to_node, edge_type)
        if edge_key in self._edge_keys:
            raise DuplicateEdgeError(f"Duplicate graph edge: {edge_key}")
        self._edge_keys.add(edge_key)
        edge = GraphEdge(from_node, to_node, edge_type)
        self.edges.append(edge)
        self._outgoing_edges.setdefault(from_node, []).append(edge)
        self._incoming_edges.setdefault(to_node, []).append(edge)

    def get_incoming_edges(self, node_id: str) -> List[GraphEdge]:
        return list(self._incoming_edges.get(node_id, ()))

    def get_outgoing_edges(self, node_id: str) -> List[GraphEdge]:
        return list(self._outgoing_edges.get(node_id, ()))

    def node_ids(self) -> Iterable[str]:
        yield self.package_root_node
        yield from self.parts
        yield from self.relationship_parts
        yield from self.relationships
        yield from self.content_types
        yield from self.inline_references
        yield from self.generic_nodes

    def __repr__(self):
        return (f"PackageGraph(parts={len(self.parts)}, relationship_parts={len(self.relationship_parts)}, "
                f"relationships={len(self.relationships)}, content_types={len(self.content_types)}, "
                f"inline_references={len(self.inline_references)}, generic_nodes={len(self.generic_nodes)}, "
                f"edges={len(self.edges)}, package_roots={len(self.package_roots)})")
