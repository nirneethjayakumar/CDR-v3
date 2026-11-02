"""
Framework abstractions for declarative threat detection.

This module defines the immutable contracts used by the analysis pipeline:
ThreatMatch evidence, the ThreatMatcher interface, and DeclarativeThreatMatcher
for evaluating canonical ThreatDefinition conditions against PackageGraph nodes.
"""
from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, FrozenSet, Optional

from core_engine.core.entities import PackageGraph, TargetMode
from .enums import ConditionOperator, GraphNodeType, ThreatCategory, ThreatSeverity
from .threat_definition import ThreatCondition, ThreatDefinition

__all__ = [
    "ThreatMatch",
    "ThreatMatcher",
    "DeclarativeThreatMatcher",
    "StrictAllowlistMatcher",
]


@dataclass(frozen=True)
class ThreatMatch:
    """Immutable evidence that a threat definition matched a graph node."""

    definition: ThreatDefinition
    node_id: str
    explanation: str



class ThreatMatcher(ABC):
    """
    Abstract interface implemented by all threat matchers.

    A matcher evaluates exactly one graph node and either returns immutable
    threat evidence or None. Matchers never traverse the graph and never
    modify it.
    """

    @property
    @abstractmethod
    def applicable_node_types(self) -> FrozenSet[GraphNodeType]:
        """Node types this matcher should be indexed under in the registry."""

    @abstractmethod
    def matches(
        self,
        graph: PackageGraph,
        node_id: str,
    ) -> Optional[ThreatMatch]:
        """Evaluate one graph node."""


@dataclass(frozen=True)
class DeclarativeThreatMatcher(ThreatMatcher):
    """
    Evaluates node-local declarative rules from a canonical ThreatDefinition.

    Every condition on the definition must hold (logical AND). This class
    performs no graph traversal, package mutation, or reconstruction.
    """

    definition: ThreatDefinition

    @property
    def applicable_node_types(self) -> FrozenSet[GraphNodeType]:
        return self.definition.node_types

    def matches(
        self,
        graph: PackageGraph,
        node_id: str,
    ) -> Optional[ThreatMatch]:
        node_type = self._node_type(graph, node_id)

        if node_type not in self.definition.node_types:
            return None

        if not self._matches(graph, node_id):
            return None

        return ThreatMatch(
            definition=self.definition,
            node_id=node_id,
            explanation=self._explanation(graph, node_id),
        )

    def _matches(self, graph: PackageGraph, node_id: str) -> bool:
        for condition in self.definition.conditions:
            actual = self._resolve_field(graph, node_id, condition.field)
            if not self._evaluate_condition(actual, condition):
                return False
        return True

    @staticmethod
    def _node_type(graph: PackageGraph, node_id: str) -> Optional[GraphNodeType]:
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
        if node_id == graph.package_root_node:
            return GraphNodeType.PACKAGE_ROOT
            
        if node_id in graph.generic_nodes:
            node_data = graph.generic_nodes[node_id]
            if isinstance(node_data, dict) and "type" in node_data:
                try:
                    return GraphNodeType(node_data["type"])
                except ValueError:
                    pass
                    
        return None

    @staticmethod
    def _resolve_field(graph: PackageGraph, node_id: str, field: str) -> Any:
        if node_id in graph.relationships:
            relationship = graph.relationships[node_id]
            if field == "relationship_type":
                return relationship.relationship_type
            if field == "target_mode":
                return relationship.target_mode.value
            if field == "target_uri":
                return relationship.target_uri
            if field == "resolved_part":
                return relationship.resolved_part
            if field == "id":
                return relationship.id
            if field == "is_malformed_path":
                return relationship.is_malformed_path

        if node_id in graph.content_types:
            content_type = graph.content_types[node_id]
            if field == "content_type":
                return content_type.content_type
            if field == "kind":
                return content_type.kind.value
            if field == "extension":
                return content_type.extension
            if field == "part_name":
                return content_type.part_name

        if node_id in graph.parts:
            part = graph.parts[node_id]
            if field == "name":
                return part.name

        if node_id in graph.relationship_parts:
            rel_part = graph.relationship_parts[node_id]
            if field == "name":
                return rel_part.name
            if field == "owning_part":
                return rel_part.owning_part
            if field == "is_malformed_path":
                return rel_part.is_malformed_path

        if node_id in graph.inline_references:
            inline_ref = graph.inline_references[node_id]
            if field == "relationship_id":
                return inline_ref.relationship_id
            if field == "source_part":
                return inline_ref.source_part
            if field == "container_element":
                return inline_ref.container_element

        if node_id in graph.generic_nodes:
            node_data = graph.generic_nodes[node_id]
            if isinstance(node_data, dict):
                if field in node_data:
                    return node_data[field]
                if "obj" in node_data:
                    obj = node_data["obj"]
                    # Support extracting from pikepdf Dictionary without hard dependency
                    # (only imported/used if pikepdf is present and obj is a Dictionary)
                    try:
                        from pikepdf import Dictionary, Name
                        if isinstance(obj, Dictionary):
                            key = Name(f"/{field}") if not field.startswith("/") else Name(field)
                            if key in obj:
                                val = obj[key]
                                if isinstance(val, Name):
                                    return str(val)
                                return str(val)
                    except ImportError:
                        pass

        return None

    @staticmethod
    def _evaluate_condition(actual: Any, condition: ThreatCondition) -> bool:
        if actual is None:
            return False

        expected = condition.value
        operator = condition.operator

        if operator is ConditionOperator.EQUALS:
            return actual == expected
        if operator is ConditionOperator.CONTAINS:
            return str(expected) in str(actual)
        if operator is ConditionOperator.MATCHES_REGEX:
            return re.search(str(expected), str(actual)) is not None

        return False

    def _explanation(self, graph: PackageGraph, node_id: str) -> str:
        return self.definition.description

@dataclass(frozen=True)
class StrictAllowlistMatcher(ThreatMatcher):
    """
    Evaluates GraphNodeType.RELATIONSHIP nodes against a strict allowlist.
    Returns a ThreatMatch (flagging for removal) if the relationship type
    is NOT in the allowed_types list.
    """
    allowed_types: FrozenSet[str]

    @property
    def applicable_node_types(self) -> FrozenSet[GraphNodeType]:
        return frozenset({GraphNodeType.RELATIONSHIP})

    def matches(self, graph: PackageGraph, node_id: str) -> Optional[ThreatMatch]:
        if node_id not in graph.relationships:
            return None
            
        relationship = graph.relationships[node_id]
        
        if relationship.relationship_type not in self.allowed_types:
            # We must return a ThreatMatch to trigger removal
            # Since we don't have a ThreatDefinition for this (it's implicit),
            # we create a synthetic one with calibrated severity based on target type.
            target_uri_str = str(relationship.target_uri or "").lower()
            is_external = (
                relationship.target_mode == TargetMode.EXTERNAL
                or target_uri_str.startswith(("http://", "https://", "ftp://", "file://", "\\\\"))
            )

            # Check if this unlisted relationship targets a binary or embedded executable object
            is_binary_target = (
                target_uri_str.endswith((".bin", ".exe", ".dll", ".vbs", ".bat", ".cmd", ".ps1", ".ocx", ".scr", ".cpl", ".msi"))
                or "embeddings/" in target_uri_str
                or "oleobject" in target_uri_str
                or "activex" in target_uri_str
            )

            if is_binary_target:
                severity = ThreatSeverity.CRITICAL
                category = ThreatCategory.EMBEDDED_OBJECT
                threat_name = "Unrecognized Binary Payload Relationship"
                threat_desc = f"Relationship type '{relationship.relationship_type}' targets embedded binary payload '{relationship.target_uri}' outside the allowlist."
            elif is_external:
                severity = ThreatSeverity.HIGH
                category = ThreatCategory.EXTERNAL_REFERENCE
                threat_name = "Unrecognized External Relationship"
                threat_desc = f"External relationship type '{relationship.relationship_type}' targeting '{relationship.target_uri}' is not in the strict allowlist."
            else:
                severity = ThreatSeverity.LOW
                category = ThreatCategory.BINARY
                threat_name = "Unrecognized Relationship Type"
                threat_desc = f"Relationship type '{relationship.relationship_type}' is not in the strict allowlist."
            
            dummy_condition = ThreatCondition(
                field="relationship_type",
                operator=ConditionOperator.EQUALS,
                value=relationship.relationship_type
            )
            
            synthetic_def = ThreatDefinition(
                id="POLICY-ALLOWLIST-VIOLATION",
                name=threat_name,
                description=threat_desc,
                category=category,
                severity=severity,
                node_types=frozenset({GraphNodeType.RELATIONSHIP}),
                conditions=(dummy_condition,),
                enabled=True
            )
            
            return ThreatMatch(
                definition=synthetic_def,
                node_id=node_id,
                explanation=synthetic_def.description
            )
            
        return None


@dataclass(frozen=True)
class StrictPdfAllowlistMatcher(ThreatMatcher):
    """
    Evaluates GraphNodeType.PDF_ACTION nodes against a strict allowlist.
    Returns a ThreatMatch (flagging for removal) if the action type (/S)
    is NOT in the allowed_actions list.
    """
    allowed_actions: FrozenSet[str]

    @property
    def applicable_node_types(self) -> FrozenSet[GraphNodeType]:
        return frozenset({GraphNodeType.PDF_ACTION})

    def matches(self, graph: PackageGraph, node_id: str) -> Optional[ThreatMatch]:
        if node_id not in graph.generic_nodes:
            return None
            
        node_data = graph.generic_nodes[node_id]
        if node_data.get("type") != GraphNodeType.PDF_ACTION.value:
            return None
            
        action_type = node_data.get("key")
        
        # In PDF_ACTION, 'key' stores the action type from the S field or similar mapping.
        # Let's extract the actual action type robustly.
        actual_action = None
        if "obj" in node_data:
            obj = node_data["obj"]
            try:
                from pikepdf import Dictionary, Name
                if isinstance(obj, Dictionary) and Name.S in obj:
                    val = obj[Name.S]
                    if isinstance(val, Name):
                        actual_action = str(val)
            except ImportError:
                pass
                
        # Fallback to key if extraction failed
        if not actual_action:
            actual_action = f"/{action_type}" if not str(action_type).startswith("/") else str(action_type)

        if actual_action not in self.allowed_actions:
            dummy_condition = ThreatCondition(
                field="action_type",
                operator=ConditionOperator.EQUALS,
                value=actual_action
            )
            
            definition = ThreatDefinition(
                id=f"PDF-DENY-UNKNOWN-ACTION",
                name=f"Unknown/Disallowed Action: {actual_action}",
                category=ThreatCategory.INTERACTIVE_ACTION,
                severity=ThreatSeverity.MEDIUM,
                description=f"Action type {actual_action} is not in the strict allowlist and has been dropped.",
                node_types=frozenset({GraphNodeType.PDF_ACTION}),
                conditions=(dummy_condition,)
            )
            
            return ThreatMatch(
                definition=definition,
                node_id=node_id,
                explanation=f"Strict allowlist enforcement: dropped unknown action {actual_action}"
            )
            
        return None


@dataclass(frozen=True)
class StrictPdfAnnotationAllowlistMatcher(ThreatMatcher):
    """
    Enforces a strict default-deny allowlist for PDF annotations.
    Any annotation type not explicitly allowed is flagged as a threat and removed.
    """
    allowed_annotations: FrozenSet[str]

    @property
    def applicable_node_types(self) -> FrozenSet[GraphNodeType]:
        return frozenset({GraphNodeType.PDF_ANNOTATION})

    def matches(self, graph: PackageGraph, node_id: str) -> Optional[ThreatMatch]:
        node_type = DeclarativeThreatMatcher._node_type(graph, node_id)
        if node_type != GraphNodeType.PDF_ANNOTATION:
            return None

        node_data = graph.generic_nodes[node_id]
        obj = node_data.get("obj")
        
        actual_subtype = "Unknown"
        try:
            from pikepdf import Dictionary, Name
            if isinstance(obj, Dictionary) and Name.Subtype in obj:
                val = obj[Name.Subtype]
                if isinstance(val, Name):
                    actual_subtype = str(val)
        except ImportError:
            pass

        if actual_subtype not in self.allowed_annotations:
            dummy_condition = ThreatCondition(
                field="subtype",
                operator=ConditionOperator.EQUALS,
                value=actual_subtype
            )
            
            definition = ThreatDefinition(
                id=f"PDF-DENY-UNKNOWN-ANNOTATION",
                name=f"Unknown/Disallowed Annotation: {actual_subtype}",
                category=ThreatCategory.INTERACTIVE_ACTION,
                severity=ThreatSeverity.LOW,
                description=f"Annotation subtype {actual_subtype} is not in the strict allowlist and has been dropped.",
                node_types=frozenset({GraphNodeType.PDF_ANNOTATION}),
                conditions=(dummy_condition,)
            )
            
            return ThreatMatch(
                definition=definition,
                node_id=node_id,
                explanation=f"Strict allowlist enforcement: dropped unknown annotation {actual_subtype}"
            )
            
        return None
