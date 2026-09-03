from dataclasses import dataclass
from pathlib import Path
from typing import Tuple

from core_engine.ooxml.graph_builder import Builder
from core_engine.core.graph_validator import GraphValidator
from core_engine.ooxml.writer import Writer
from core_engine.core.engine import Engine
from core_engine.core.transformation.execution_plan import ExecutionPlan, ExecutionPlanBuilder
from core_engine.core.threats.threat_matchers import ThreatMatch
from core_engine.core.threats.threat_loader import ThreatLoader
from core_engine.core.threats.threat_matcher_factory import ThreatMatcherFactory


_DEFAULT_DATABASE_DIR = Path(__file__).parent / "threats" / "database"


@dataclass(frozen=True)
class OOXMLScanReport:
    """Outcome report containing execution plan and extracted threat evidence."""

    output_path: str
    plan: ExecutionPlan
    threat_matches: Tuple[ThreatMatch, ...]


class OOXMLCDREngine:
    """
    High-level façade over the complete OOXML CDR pipeline.

    The application layer should call::

        OOXMLCDREngine().sanitize(input_path, output_path)
        # or OOXMLCDREngine().sanitize_with_report(input_path, output_path)
    """

    def __init__(
        self, 
        database_paths: list[Path | str] | None = None,
        disable_allowlist: bool = False,
        disable_gc: bool = False
    ) -> None:
        if database_paths is None:
            database_paths = [
                _DEFAULT_DATABASE_DIR / "relationship_threats.json",
                _DEFAULT_DATABASE_DIR / "content_types_threats.json",
            ]

        self._builder = Builder()
        self._validator = GraphValidator()
        self._loader = ThreatLoader()
        self._factory = ThreatMatcherFactory()
        self._writer = Writer()

        definitions = self._loader.load(database_paths)
        
        # Enforce strict Default-Deny allowlist
        import json
        from core_engine.core.threats.threat_matchers import StrictAllowlistMatcher
        
        allowlist_path = _DEFAULT_DATABASE_DIR / "allowed_relationships.json"
        extra_matchers = []
        if allowlist_path.exists() and not disable_allowlist:
            with open(allowlist_path, "r", encoding="utf-8") as f:
                allowlist_data = json.load(f)
                allowed_types = frozenset(allowlist_data.get("allowed_relationship_types", []))
                extra_matchers.append(StrictAllowlistMatcher(allowed_types=allowed_types))

        registry = self._factory.create(definitions, extra_matchers=extra_matchers)
        self._engine = Engine(registry, plan_builder_factory=ExecutionPlanBuilder, disable_gc=disable_gc)

    def sanitize(self, input_path: str, output_path: str) -> str:
        report = self.sanitize_with_report(input_path, output_path)
        return report.output_path

    def sanitize_with_report(self, input_path: str, output_path: str) -> OOXMLScanReport:
        graph = self._builder.build(input_path)
        self._validator.validate(graph)
        plan = self._engine.analyze(graph)
        self._writer.write(Path(input_path), plan, Path(output_path))

        all_matches: list[ThreatMatch] = []
        for op in plan.operations:
            for match in op.threat_matches:
                if match not in all_matches:
                    all_matches.append(match)

        return OOXMLScanReport(
            output_path=output_path,
            plan=plan,
            threat_matches=tuple(all_matches),
        )

