"""
pdf/cdr_engine.py
=================

Orchestrator for the PDF CDR Pipeline.
"""

from pathlib import Path
from pikepdf import Pdf
from typing import Optional, List

from core_engine.core.engine import Engine
from core_engine.core.graph_validator import GraphValidator
from core_engine.core.threats.threat_loader import ThreatLoader
from core_engine.core.threats.threat_matcher_factory import ThreatMatcherRegistry, ThreatMatcherFactory
from core_engine.core.transformation.execution_plan import ExecutionPlanBuilder

from .builder import PdfGraphBuilder
from .writer import PdfWriter


class PdfCDREngine:
    """End-to-end PDF CDR Pipeline Orchestrator."""

    def __init__(self, database_paths: Optional[List[Path]] = None):
        if database_paths is None:
            # Default database
            default_db = Path(__file__).parent / "threats" / "database" / "pdf_threats.json"
            database_paths = [default_db]

        self._loader = ThreatLoader()
        definitions = self._loader.load(database_paths)
        
        factory = ThreatMatcherFactory()
        self.registry = factory.create(definitions)
        self.engine = Engine(self.registry, plan_builder_factory=ExecutionPlanBuilder)

    def sanitize(self, input_path: str, output_path: str):
        """Sanitize a PDF document and return an empty report (for testing)."""
        return self.sanitize_with_report(input_path, output_path)

    def sanitize_with_report(self, input_path: str, output_path: str):
        """
        Executes the full pipeline: Parse -> Build -> Validate -> Analyze -> Reconstruct
        """
        
        # 1. Parse and Build
        with Pdf.open(input_path) as pdf:
            builder = PdfGraphBuilder(pdf)
            graph = builder.build()
            
            # 2. Validate Topology
            GraphValidator.validate(graph)
            
            # 3. Analyze (Dependency Closure)
            execution_plan = self.engine.analyze(graph)
            
            # 4. Reconstruct and Enforce Grammar
            writer = PdfWriter(pdf)
            writer.apply_plan(execution_plan)
            writer.write(output_path)
            
        # Returning a dummy report to maintain interface parity with OOXML
        return type("PdfScanReport", (), {"total_score": 0, "provenance": "{}"})()
