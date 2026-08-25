"""
pdf/builder.py
==============

Constructs a Dependency-Aware PackageGraph from a PDF document.
Focuses on high-level interactive elements (AcroForms, Actions, Annotations).
"""

from typing import Any, Dict
from pikepdf import Pdf, Name, Dictionary, Array
from core_engine.core.entities import PackageGraph, EdgeType
from core_engine.core.threats.enums import GraphNodeType

class PdfNodeId:
    @staticmethod
    def root() -> str:
        return "PDF::ROOT"

    @staticmethod
    def obj(obj_num: int, gen_num: int) -> str:
        return f"PDF::OBJ::{obj_num}_{gen_num}"

class PdfGraphBuilder:
    """Builds a PackageGraph from a pikepdf document."""

    def __init__(self, pdf: Pdf):
        self.pdf = pdf
        self.graph = PackageGraph()
        self._visited: set[str] = set()

    def build(self) -> PackageGraph:
        # Override the canonical root node to use the PDF Root
        self.graph.package_root_node = PdfNodeId.root()
        self.graph.package_roots.append(PdfNodeId.root())
        
        # Add root catalog node
        self.graph.add_generic_node(
            PdfNodeId.root(), 
            {"type": GraphNodeType.PDF_ROOT.value, "obj": self.pdf.Root}
        )
        
        self._parse_catalog(self.pdf.Root, PdfNodeId.root())
        return self.graph

    def _parse_catalog(self, catalog: Dictionary, parent_id: str):
        if Name.AcroForm in catalog:
            self._parse_acroform(catalog.AcroForm, parent_id)
            
        if Name.OpenAction in catalog:
            self._parse_action(catalog.OpenAction, parent_id, "OpenAction")

    def _parse_acroform(self, acro_form: Dictionary, parent_id: str):
        # We don't always have obj/gen for inline dictionaries, so we use a structural ID if needed.
        obj_num = getattr(acro_form, 'objnum', None)
        gen_num = getattr(acro_form, 'gennum', None)
        
        if obj_num is not None:
            node_id = PdfNodeId.obj(obj_num, gen_num)
        else:
            node_id = f"{parent_id}::AcroForm"
            
        if node_id in self._visited:
            self.graph.add_edge(parent_id, node_id, EdgeType.PDF_REFERENCE)
            return
            
        self._visited.add(node_id)
        
        self.graph.add_generic_node(
            node_id, 
            {"type": GraphNodeType.PDF_ACROFORM.value, "obj": acro_form}
        )
        self.graph.add_edge(parent_id, node_id, EdgeType.PDF_REFERENCE)
        
        # XFA stream
        if Name.XFA in acro_form:
            xfa_node_id = f"{node_id}::XFA"
            self.graph.add_generic_node(
                xfa_node_id, 
                {"type": GraphNodeType.PDF_STREAM.value, "key": Name.XFA}
            )
            self.graph.add_edge(node_id, xfa_node_id, EdgeType.PDF_REFERENCE)
            
        # Actions in AcroForm
        if Name.AA in acro_form:
            self._parse_action(acro_form.AA, node_id, "AA")
            
        # JS scripts directly
        for js_key in (Name.JS, Name.JavaScript):
            if js_key in acro_form:
                js_id = f"{node_id}::{js_key}"
                self.graph.add_generic_node(
                    js_id, 
                    {"type": GraphNodeType.PDF_JAVASCRIPT.value, "key": js_key}
                )
                self.graph.add_edge(node_id, js_id, EdgeType.PDF_REFERENCE)

        # Fields
        if Name.Fields in acro_form:
            self._parse_fields(acro_form.Fields, node_id)

    def _parse_fields(self, fields: Array, parent_id: str):
        for idx, field in enumerate(fields):
            field_id = f"{parent_id}::Field_{idx}"
            self.graph.add_generic_node(
                field_id, 
                {"type": GraphNodeType.PDF_DICTIONARY.value, "obj": field}
            )
            self.graph.add_edge(parent_id, field_id, EdgeType.PDF_REFERENCE)
            
            # Sub-fields and actions
            if Name.AA in field:
                self._parse_action(field.AA, field_id, "AA")
            if Name.A in field:
                self._parse_action(field.A, field_id, "A")
            for js_key in (Name.JS, Name.JavaScript):
                if js_key in field:
                    js_id = f"{field_id}::{js_key}"
                    self.graph.add_generic_node(
                        js_id, 
                        {"type": GraphNodeType.PDF_JAVASCRIPT.value, "key": js_key}
                    )
                    self.graph.add_edge(field_id, js_id, EdgeType.PDF_REFERENCE)
            if Name.Kids in field:
                self._parse_fields(field.Kids, field_id)

    def _parse_action(self, action_dict: Dictionary, parent_id: str, action_type: str):
        obj_num = getattr(action_dict, 'objnum', None)
        gen_num = getattr(action_dict, 'gennum', None)
        
        if obj_num is not None:
            node_id = PdfNodeId.obj(obj_num, gen_num)
        else:
            node_id = f"{parent_id}::Action_{action_type}"
            
        if node_id in self._visited:
            self.graph.add_edge(parent_id, node_id, EdgeType.PDF_REFERENCE)
            return
            
        self._visited.add(node_id)
        
        self.graph.add_generic_node(
            node_id, 
            {"type": GraphNodeType.PDF_ACTION.value, "key": action_type, "obj": action_dict}
        )
        self.graph.add_edge(parent_id, node_id, EdgeType.PDF_REFERENCE)
