"""Contract tests for core OOXML CDR interfaces (no OOXML fixtures required)."""

from __future__ import annotations

from pathlib import Path

from core_engine.ooxml.cdr_engine import OOXMLCDREngine
from core_engine.core.engine import Engine
from core_engine.core.entities import NodeId, PackageGraph, Relationship, TargetMode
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
from core_engine.core.transformation.execution_plan import (
    ExecutionPlanBuilder,
    OperationType,
    PlanOperation,
)


DATABASE_DIR = Path(__file__).resolve().parents[1] / "core_engine" / "ooxml" / "threats" / "database"

RELATIONSHIP_DEFINITION_COUNT = 5
CONTENT_TYPE_DEFINITION_COUNT = 5


def _load_registry():
    definitions = ThreatLoader().load(
        [
            DATABASE_DIR / "relationship_threats.json",
            DATABASE_DIR / "content_types_threats.json",
        ]
    )
    return ThreatMatcherFactory().create(definitions), definitions


def _external_relationship_graph() -> tuple[PackageGraph, str]:
    graph = PackageGraph()
    rel_id = NodeId.relationship("_rels/.rels", "rIdExternal")
    graph.add_relationship(
        Relationship(
            id=rel_id,
            relationship_type=(
                "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink"
            ),
            target_uri="http://example.com",
            target_mode=TargetMode.EXTERNAL,
        )
    )
    return graph, rel_id


def _external_relationship_definition() -> ThreatDefinition:
    return ThreatDefinition(
        id="test-external-rel",
        name="External relationship (test)",
        description="Synthetic external relationship rule",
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


def test_threat_loader_and_factory_produce_indexed_registry():
    registry, definitions = _load_registry()
    assert len(definitions) == RELATIONSHIP_DEFINITION_COUNT + CONTENT_TYPE_DEFINITION_COUNT

    relationship_matchers = registry.matchers_for(GraphNodeType.RELATIONSHIP)
    content_type_matchers = registry.matchers_for(GraphNodeType.CONTENT_TYPE)

    assert len(relationship_matchers) == RELATIONSHIP_DEFINITION_COUNT
    assert len(content_type_matchers) == CONTENT_TYPE_DEFINITION_COUNT
    assert all(isinstance(m, DeclarativeThreatMatcher) for m in relationship_matchers)
    assert all(
        GraphNodeType.RELATIONSHIP in m.applicable_node_types
        for m in relationship_matchers
    )


def test_declarative_matcher_evaluates_relationship_condition():
    definition = _external_relationship_definition()
    matcher = DeclarativeThreatMatcher(definition)
    graph, rel_id = _external_relationship_graph()

    result = matcher.matches(graph, rel_id)

    assert isinstance(result, ThreatMatch)
    assert result.definition is definition
    assert result.node_id == rel_id
    assert GraphNodeType.RELATIONSHIP in matcher.applicable_node_types


def test_declarative_matcher_returns_none_when_conditions_fail():
    definition = _external_relationship_definition()
    matcher = DeclarativeThreatMatcher(definition)
    graph, rel_id = _external_relationship_graph()
    internal_id = NodeId.relationship("_rels/.rels", "rIdInternal")
    graph.add_relationship(
        Relationship(
            id=internal_id,
            relationship_type=(
                "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink"
            ),
            target_uri="http://example.com",
            target_mode=TargetMode.INTERNAL,
        )
    )

    assert matcher.matches(graph, internal_id) is None


def test_engine_analyze_produces_writer_applicable_remove_plan():
    definition = _external_relationship_definition()
    registry = ThreatMatcherFactory().create([definition])
    engine = Engine(registry, plan_builder_factory=ExecutionPlanBuilder)
    graph, rel_id = _external_relationship_graph()

    plan = engine.analyze(graph)

    assert plan.is_node_scheduled_for_removal(rel_id)
    remove_ops = plan.operations_for_node(rel_id)
    assert len(remove_ops) == 1
    op = remove_ops[0]
    assert op.operation is OperationType.REMOVE_NODE
    assert op.target_node.startswith("REL::")
    assert op.threat_matches[0].definition.category is ThreatCategory.EXTERNAL_REFERENCE


def test_execution_plan_operations_for_category_uses_definition_category():
    definition = _external_relationship_definition()
    match = ThreatMatch(
        definition=definition,
        node_id="REL::_rels/.rels::rIdExternal",
        explanation=definition.description,
    )
    operation = PlanOperation(
        operation=OperationType.REMOVE_NODE,
        target_node=match.node_id,
        threat_matches=(match,),
        explanation="test",
    )
    plan = ExecutionPlanBuilder()
    plan.add(operation)
    built = plan.build()

    assert built.operations_for_category(ThreatCategory.EXTERNAL_REFERENCE) == (operation,)
    assert built.operations_for_category(ThreatCategory.MACRO) == ()


def test_ooxml_cdr_engine_wires_loader_factory_and_engine():
    engine = OOXMLCDREngine()
    assert engine._loader is not None
    assert engine._factory is not None
    assert engine._engine is not None
