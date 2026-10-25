"""
pdf/cdr_engine.py
=================

Orchestrator for the PDF CDR Pipeline.
"""

from dataclasses import dataclass
from pathlib import Path
from pikepdf import Pdf
from typing import Optional, List, Tuple

from core_engine.core.engine import Engine
from core_engine.core.graph_validator import GraphValidator
from core_engine.core.threats.threat_loader import ThreatLoader
from core_engine.core.threats.threat_matcher_factory import ThreatMatcherRegistry, ThreatMatcherFactory
from core_engine.core.threats.threat_matchers import ThreatMatch
from core_engine.core.transformation.execution_plan import ExecutionPlan, ExecutionPlanBuilder

from .builder import PdfGraphBuilder
from .writer import PdfWriter
from .screener import PDFIDScreener, PDFPreTriageError, PDFIDReport

@dataclass(frozen=True)
class PdfScanReport:
    """Outcome report containing execution plan, threat evidence, and pre-triage report."""

    output_path: str
    plan: ExecutionPlan
    threat_matches: Tuple[ThreatMatch, ...]
    screener_report: Optional[PDFIDReport] = None



class PdfCDREngine:
    """End-to-end PDF CDR Pipeline Orchestrator."""

    def __init__(
        self,
        database_paths: Optional[List[Path]] = None,
        disable_allowlist: bool = False
    ):
        if database_paths is None:
            # Default database
            default_db = Path(__file__).parent / "threats" / "database" / "pdf_threats.json"
            database_paths = [default_db]

        self._loader = ThreatLoader()
        definitions = self._loader.load(database_paths)
        
        # Enforce strict Default-Deny allowlist for PDF actions and annotations
        import json
        from core_engine.core.threats.threat_matchers import StrictPdfAllowlistMatcher, StrictPdfAnnotationAllowlistMatcher
        
        allowlist_path = Path(__file__).parent / "threats" / "database" / "allowed_pdf_actions.json"
        extra_matchers = []
        if allowlist_path.exists() and not disable_allowlist:
            with open(allowlist_path, "r", encoding="utf-8") as f:
                allowlist_data = json.load(f)
                allowed_actions = frozenset(allowlist_data.get("allowed_actions", []))
                allowed_annotations = frozenset(allowlist_data.get("allowed_annotations", []))
                
                extra_matchers.append(StrictPdfAllowlistMatcher(allowed_actions=allowed_actions))
                extra_matchers.append(StrictPdfAnnotationAllowlistMatcher(allowed_annotations=allowed_annotations))
        
        factory = ThreatMatcherFactory()
        self.registry = factory.create(definitions, extra_matchers=extra_matchers)
        self.engine = Engine(self.registry, plan_builder_factory=ExecutionPlanBuilder)

    def sanitize(self, input_path: str, output_path: str):
        """Sanitize a PDF document and return an empty report (for testing)."""
        return self.sanitize_with_report(input_path, output_path)

    def sanitize_with_report(self, input_path: str, output_path: str):
        """
        Executes the full pipeline:
        0. Pre-Parser Triage Screener (PDFID Circuit Breaker)
        1. Parse and Build
        2. Validate Topology
        3. Analyze (Dependency Closure)
        4. Reconstruct and Enforce Grammar
        """
        # 0. Pre-Parser Triage Screener (Fast linear regex triage on raw bytes)
        screener = PDFIDScreener()
        triage_report = screener.inspect(input_path)
        if not triage_report.is_safe_to_parse:
            raise PDFPreTriageError(triage_report.rejection_reason)
        
        # 1. Parse and Build (C++ QPDF / pikepdf AST)
        with Pdf.open(input_path) as pdf:
            builder = PdfGraphBuilder(pdf)
            graph = builder.build()
            
            # 2. Validate Topology
            GraphValidator.validate(graph)
            
            # 3. Analyze (Dependency Closure)
            execution_plan = self.engine.analyze(graph)
            
            # 4. Reconstruct and Enforce Grammar
            writer = PdfWriter(pdf)
            writer.apply_plan(execution_plan, graph)
            writer.write(output_path)
            
        all_matches: list[ThreatMatch] = []
        for op in execution_plan.operations:
            for match in op.threat_matches:
                if match not in all_matches:
                    all_matches.append(match)
                    
        return PdfScanReport(
            output_path=output_path,
            plan=execution_plan,
            threat_matches=tuple(all_matches),
            screener_report=triage_report,
        )
