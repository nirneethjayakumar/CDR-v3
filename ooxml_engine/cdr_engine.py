from pathlib import Path

from .graph_builder import Builder
from .graph_validator import GraphValidator
from .writer import Writer
from .engine import Engine
from .transformation.execution_plan import ExecutionPlanBuilder

from .threats.threat_loader import ThreatLoader
from .threats.threat_matcher_factory import ThreatMatcherFactory


_DEFAULT_DATABASE_DIR = Path(__file__).parent / "threats" / "database"


class OOXMLCDREngine:
    """
    High-level façade over the complete OOXML CDR pipeline.

    The application layer should call::

        OOXMLCDREngine().sanitize(input_path, output_path)
    """

    def __init__(self, database_paths: list[Path | str] | None = None) -> None:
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
        registry = self._factory.create(definitions)
        self._engine = Engine(registry, plan_builder_factory=ExecutionPlanBuilder)

    def sanitize(self, input_path: str, output_path: str) -> str:
        graph = self._builder.build(input_path)
        self._validator.validate(graph)
        plan = self._engine.analyze(graph)
        self._writer.write(Path(input_path), plan, Path(output_path))
        return output_path
