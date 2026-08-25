"""Read-only semantic validation for constructed OOXML package graphs."""

from collections import deque
from typing import Dict, Iterable, Set

from core_engine.core.entities import ContentTypeKind, EdgeType, PackageGraph, TargetMode
from core_engine.core.exceptions import GraphValidationError
from core_engine.core.entities import NodeId


class GraphValidator:
    """Validate PackageGraph invariants without parsing or mutating the graph."""

    @classmethod
    def validate(cls, graph: PackageGraph) -> None:
        """Raise GraphValidationError when *graph* is not structurally consistent."""
        if graph.package_root_node == "PDF::ROOT":
            # PDF graphs have different structural invariants (validated during reconstruction)
            return
            
        cls._validate_node_identities(graph)
        cls._validate_edges(graph)
        cls._validate_ownership(graph)
        cls._validate_relationships(graph)
        cls._validate_inline_references(graph)
        cls._validate_content_types(graph)
        cls._validate_package_roots(graph)
        cls._validate_connectivity(graph)

    @staticmethod
    def _validate_node_identities(graph: PackageGraph) -> None:
        collections: Dict[str, Iterable[str]] = {
            "parts": graph.parts,
            "relationship parts": graph.relationship_parts,
            "relationships": graph.relationships,
            "content types": graph.content_types,
            "inline references": graph.inline_references,
        }
        all_node_ids: Set[str] = {graph.package_root_node}
        for label, node_ids in collections.items():
            for node_id in node_ids:
                if node_id in all_node_ids:
                    raise GraphValidationError(f"Duplicate node identity in {label}: {node_id}")
                all_node_ids.add(node_id)

        if graph.package_root_node not in (NodeId.PACKAGE_ROOT, "PDF::ROOT"):
            raise GraphValidationError(f"Package root node identity is not canonical: {graph.package_root_node}")
        for node_id, part in graph.parts.items():
            GraphValidator._expect(node_id == NodeId.part(part.name), f"Invalid package part identity: {node_id}")
        for node_id, rel_part in graph.relationship_parts.items():
            GraphValidator._expect(node_id == NodeId.relationship_part(rel_part.name), f"Invalid relationship part identity: {node_id}")
        for node_id, relationship in graph.relationships.items():
            GraphValidator._expect(node_id == relationship.id and node_id.startswith("REL::"), f"Invalid relationship identity: {node_id}")
        for node_id, content_type in graph.content_types.items():
            expected = (NodeId.default_content_type(content_type.extension)
                        if content_type.kind is ContentTypeKind.DEFAULT
                        else NodeId.content_type(content_type.part_name))
            GraphValidator._expect(node_id == expected, f"Invalid content type identity: {node_id}")
        for node_id, reference in graph.inline_references.items():
            GraphValidator._expect(node_id == reference.id, f"Invalid inline reference identity: {node_id}")
            GraphValidator._expect(node_id.startswith(f"INLINE::{reference.source_part}::"), f"Invalid inline reference identity: {node_id}")

    @staticmethod
    def _validate_edges(graph: PackageGraph) -> None:
        node_ids = set(graph.node_ids())
        seen = set()
        for edge in graph.edges:
            GraphValidator._expect(isinstance(edge.edge_type, EdgeType), f"Invalid edge type: {edge.edge_type!r}")
            GraphValidator._expect(edge.from_node in node_ids, f"Edge source does not exist: {edge.from_node}")
            GraphValidator._expect(edge.to_node in node_ids, f"Edge target does not exist: {edge.to_node}")
            GraphValidator._expect(edge.from_node != edge.to_node, f"Self-loop is not permitted: {edge.from_node}")
            edge_key = (edge.from_node, edge.to_node, edge.edge_type)
            GraphValidator._expect(edge_key not in seen, f"Duplicate edge: {edge_key}")
            seen.add(edge_key)
            GraphValidator._validate_edge_type(graph, edge)

    @staticmethod
    def _validate_edge_type(graph: PackageGraph, edge) -> None:
        part_nodes = graph.parts
        rel_part_nodes = graph.relationship_parts
        relationship_nodes = graph.relationships
        inline_nodes = graph.inline_references
        content_type_nodes = graph.content_types
        if edge.edge_type is EdgeType.CONTENT_TYPE:
            valid = edge.from_node in part_nodes and edge.to_node in content_type_nodes
        elif edge.edge_type is EdgeType.RELATIONSHIP:
            valid = edge.from_node in relationship_nodes and edge.to_node in part_nodes
        elif edge.edge_type is EdgeType.INLINE_REFERENCE:
            valid = edge.from_node in inline_nodes and edge.to_node in relationship_nodes
        else:
            valid = ((edge.from_node in part_nodes and edge.to_node in rel_part_nodes) or
                     (edge.from_node in rel_part_nodes and edge.to_node in relationship_nodes) or
                     (edge.from_node == graph.package_root_node and edge.to_node in relationship_nodes) or
                     (edge.from_node in part_nodes and edge.to_node in inline_nodes))
        GraphValidator._expect(valid, f"Incompatible {edge.edge_type.name} edge: {edge.from_node} -> {edge.to_node}")

    @staticmethod
    def _validate_ownership(graph: PackageGraph) -> None:
        for node_id, rel_part in graph.relationship_parts.items():
            owners = GraphValidator._structural_incoming(graph, node_id)
            GraphValidator._expect(len(owners) == 1, f"RelationshipPart requires one owner: {node_id}")
            GraphValidator._expect(owners[0] == NodeId.part(rel_part.owning_part), f"RelationshipPart has incorrect owner: {node_id}")
        for node_id in graph.relationships:
            owners = GraphValidator._structural_incoming(graph, node_id)
            GraphValidator._expect(len(owners) == 1, f"Relationship requires one owner: {node_id}")
            GraphValidator._expect(owners[0] == graph.package_root_node or owners[0] in graph.relationship_parts,
                                   f"Relationship has invalid owner: {node_id}")
        for node_id, reference in graph.inline_references.items():
            owners = GraphValidator._structural_incoming(graph, node_id)
            GraphValidator._expect(owners == [NodeId.part(reference.source_part)],
                                   f"InlineReference has incorrect owner: {node_id}")

    @staticmethod
    def _validate_relationships(graph: PackageGraph) -> None:
        for node_id, relationship in graph.relationships.items():
            targets = [edge.to_node for edge in graph.get_outgoing_edges(node_id)
                       if edge.edge_type is EdgeType.RELATIONSHIP]
            if relationship.target_mode is TargetMode.EXTERNAL:
                GraphValidator._expect(relationship.resolved_part is None, f"External relationship resolves internally: {node_id}")
                GraphValidator._expect(not targets, f"External relationship has package-part edge: {node_id}")
            elif relationship.resolved_part is None:
                GraphValidator._expect(not targets, f"Unresolved relationship has package-part edge: {node_id}")
            else:
                target_node = NodeId.part(relationship.resolved_part)
                GraphValidator._expect(target_node in graph.parts, f"Relationship target does not exist: {node_id}")
                GraphValidator._expect(targets == [target_node], f"Relationship target edge is invalid: {node_id}")

    @staticmethod
    def _validate_inline_references(graph: PackageGraph) -> None:
        for node_id in graph.inline_references:
            targets = [edge.to_node for edge in graph.get_outgoing_edges(node_id)
                       if edge.edge_type is EdgeType.INLINE_REFERENCE]
            GraphValidator._expect(len(targets) == 1 and targets[0] in graph.relationships,
                                   f"InlineReference does not resolve to one relationship: {node_id}")

    @staticmethod
    def _validate_content_types(graph: PackageGraph) -> None:
        for node_id, content_type in graph.content_types.items():
            if content_type.kind is ContentTypeKind.OVERRIDE:
                part_node = NodeId.part((content_type.part_name or "").lstrip("/"))
                GraphValidator._expect(part_node in graph.parts, f"Content type override targets missing part: {node_id}")
                incoming = [edge.from_node for edge in graph.get_incoming_edges(node_id)
                            if edge.edge_type is EdgeType.CONTENT_TYPE]
                GraphValidator._expect(incoming == [part_node], f"Content type override edge is invalid: {node_id}")

    @staticmethod
    def _validate_package_roots(graph: PackageGraph) -> None:
        GraphValidator._expect(graph.package_roots, "Package graph has no package root")
        for node_id in graph.package_roots:
            GraphValidator._expect(
                node_id in graph.parts or node_id in getattr(graph, 'generic_nodes', {}),
                f"Package root target does not exist: {node_id}"
            )
        for edge in graph.get_outgoing_edges(graph.package_root_node):
            GraphValidator._expect(edge.edge_type is EdgeType.STRUCTURAL and edge.to_node in graph.relationships,
                                   "Package root has invalid outgoing edge")

    @staticmethod
    def _validate_connectivity(graph: PackageGraph) -> None:
        reachable = {graph.package_root_node}
        queue = deque([graph.package_root_node])
        while queue:
            node_id = queue.popleft()
            for edge in graph.get_outgoing_edges(node_id):
                if edge.to_node not in reachable:
                    reachable.add(edge.to_node)
                    queue.append(edge.to_node)
        # Default mappings are package-wide metadata; the current IR has no per-part default edges.
        required_nodes = set(graph.node_ids()) - {
            node_id for node_id, content_type in graph.content_types.items()
            if content_type.kind is ContentTypeKind.DEFAULT
        }
        disconnected = required_nodes - reachable
        GraphValidator._expect(not disconnected, f"Disconnected graph nodes: {sorted(disconnected)}")

    @staticmethod
    def _structural_incoming(graph: PackageGraph, node_id: str) -> list[str]:
        return [edge.from_node for edge in graph.get_incoming_edges(node_id)
                if edge.edge_type is EdgeType.STRUCTURAL]

    @staticmethod
    def _expect(condition: bool, message: str) -> None:
        if not condition:
            raise GraphValidationError(message)
