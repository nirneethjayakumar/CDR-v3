"""
pdf/builder.py
==============

Constructs a Dependency-Aware PackageGraph from a PDF document.
Focuses on high-level interactive elements (AcroForms, Actions, Annotations).
"""

from typing import Any, Dict
from pikepdf import Pdf, Name, Dictionary, Array, Stream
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
        
        # Iterate over pages for annotations
        for i, page in enumerate(self.pdf.pages):
            page_id = f"PDF::Page_{i}"
            self.graph.add_generic_node(
                page_id,
                {"type": GraphNodeType.PDF_DICTIONARY.value, "obj": page}
            )
            self.graph.add_edge(PdfNodeId.root(), page_id, EdgeType.PDF_REFERENCE)
            
            if Name.Annots in page:
                self._parse_annots(page.Annots, page_id, page, Name.Annots)
                
            if Name.AA in page:
                self._parse_action(page.AA, page_id, "AA", page, Name.AA)
                
        # --- Strict Stream Validation Pass ---
        # Attackers hide buffer overflow payloads in malformed streams. 
        # Since standard readers try to decode them, they can execute code.
        # We mathematically validate stream integrity and enforce a strict Stream Allowlist here.
        safe_stream_types = {
            Name.XObject,
            Name.Font,
            Name.ObjStm,
            Name.XRef,
            Name.Metadata,
        }
        
        for obj in self.pdf.objects:
            if isinstance(obj, Stream):
                if hasattr(obj, 'objgen'):
                    stream_id = PdfNodeId.obj(obj.objgen[0], obj.objgen[1])
                else:
                    stream_id = f"PDF::Stream_{id(obj)}"
                    
                # 1. Structural Decompression Validation
                is_malformed = False
                try:
                    stream_bytes = obj.read_bytes()
                except Exception:
                    is_malformed = True
                    self.graph.add_generic_node(
                        stream_id,
                        {
                            "type": GraphNodeType.PDF_MALFORMED_STREAM.value, 
                            "obj": obj,
                            "key": "malformed_stream"
                        }
                    )
                    self.graph.add_edge(PdfNodeId.root(), stream_id, EdgeType.PDF_REFERENCE)
                    continue # Skip type validation if it's already malformed
                    
                # 2. Deep Magic Byte Inspection (Polyglot Detection)
                # Check if the uncompressed bytes start with known executable headers
                if stream_bytes.startswith(b"MZ") or stream_bytes.startswith(b"\x7fELF") or stream_bytes.startswith(b"PK\x03\x04"):
                    self.graph.add_generic_node(
                        stream_id,
                        {
                            "type": GraphNodeType.PDF_MASQUERADING_EXECUTABLE.value, 
                            "obj": obj,
                            "key": "masquerading_executable"
                        }
                    )
                    self.graph.add_edge(PdfNodeId.root(), stream_id, EdgeType.PDF_REFERENCE)
                    continue # Skip structural validation, it's already flagged for destruction
                    
                # 2. Strict Stream Type Allowlist (Positive Selection)
                # If a stream has NO /Type, it's typically a valid Page Content stream.
                if Name.Type in obj:
                    stream_type = obj.Type
                    if stream_type not in safe_stream_types:
                        # This stream has a /Type that is not strictly allowed (e.g. /EmbeddedFile, /JavaScript)
                        self.graph.add_generic_node(
                            stream_id,
                            {
                                "type": GraphNodeType.PDF_UNKNOWN_STREAM.value, 
                                "obj": obj,
                                "key": "unknown_stream"
                            }
                        )
                        self.graph.add_edge(PdfNodeId.root(), stream_id, EdgeType.PDF_REFERENCE)
                    
        return self.graph

    def _parse_annots(self, annots: Array, parent_id: str, parent_dict=None, parent_key=None):
        for idx, annot in enumerate(annots):
            annot_id = f"{parent_id}::Annot_{idx}"
            self.graph.add_generic_node(
                annot_id,
                {
                    "type": GraphNodeType.PDF_ANNOTATION.value, 
                    "obj": annot,
                    "parent_dict": parent_dict,
                    "parent_key": parent_key
                }
            )
            self.graph.add_edge(parent_id, annot_id, EdgeType.PDF_REFERENCE)
            
            if Name.A in annot:
                self._parse_action(annot.A, annot_id, "A", annot, Name.A)
            if Name.AA in annot:
                self._parse_action(annot.AA, annot_id, "AA", annot, Name.AA)

    def _parse_catalog(self, catalog: Dictionary, parent_id: str):
        if Name.AcroForm in catalog:
            self._parse_acroform(catalog.AcroForm, parent_id)
            
        if Name.OpenAction in catalog:
            self._parse_action(catalog.OpenAction, parent_id, "OpenAction", catalog, Name.OpenAction)
            
        if Name.AA in catalog:
            self._parse_action(catalog.AA, parent_id, "AA", catalog, Name.AA)
            
        if Name.Outlines in catalog:
            self._parse_outlines(catalog.Outlines, parent_id)

        if Name.Names in catalog and isinstance(catalog.Names, Dictionary):
            if Name.EmbeddedFiles in catalog.Names:
                ef_node_id = f"{parent_id}::EmbeddedFiles"
                self.graph.add_generic_node(
                    ef_node_id,
                    {
                        "type": GraphNodeType.PDF_DICTIONARY.value, 
                        "key": "EmbeddedFiles", 
                        "obj": catalog.Names.EmbeddedFiles,
                        "parent_dict": catalog.Names,
                        "parent_key": Name.EmbeddedFiles
                    }
                )
                self.graph.add_edge(parent_id, ef_node_id, EdgeType.PDF_REFERENCE)
                
            if Name.JavaScript in catalog.Names:
                js_tree_id = f"{parent_id}::Names_JavaScript"
                self.graph.add_generic_node(
                    js_tree_id,
                    {
                        "type": GraphNodeType.PDF_JAVASCRIPT.value, 
                        "key": Name.JavaScript,
                        "parent_dict": catalog.Names,
                        "parent_key": Name.JavaScript
                    }
                )
                self.graph.add_edge(parent_id, js_tree_id, EdgeType.PDF_REFERENCE)

    def _parse_outlines(self, outlines: Dictionary, parent_id: str):
        stack = [(outlines.get(Name.First), parent_id)]
        
        while stack:
            item, p_id = stack.pop()
            if not isinstance(item, Dictionary):
                continue
                
            obj_gen = getattr(item, 'objgen', (0, 0))
            node_id = PdfNodeId.obj(obj_gen[0], obj_gen[1]) if obj_gen != (0, 0) else f"{p_id}::OutlineItem_{id(item)}"
            
            if node_id in self._visited:
                continue
            self._visited.add(node_id)
            
            self.graph.add_generic_node(
                node_id,
                {"type": GraphNodeType.PDF_DICTIONARY.value, "obj": item}
            )
            self.graph.add_edge(p_id, node_id, EdgeType.PDF_REFERENCE)
            
            if Name.A in item:
                self._parse_action(item.A, node_id, "A", item, Name.A)
                
            if Name.First in item:
                stack.append((item.First, node_id))
            if Name.Next in item:
                stack.append((item.Next, p_id))

    def _parse_acroform(self, acro_form: Dictionary, parent_id: str):
        # We don't always have obj/gen for inline dictionaries, so we use a structural ID if needed.
        obj_gen = getattr(acro_form, 'objgen', (0, 0))
        
        if obj_gen != (0, 0):
            node_id = PdfNodeId.obj(obj_gen[0], obj_gen[1])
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
            self._parse_action(acro_form.AA, node_id, "AA", acro_form, Name.AA)
            
        # JS scripts directly
        for js_key in (Name.JS, Name.JavaScript):
            if js_key in acro_form:
                js_id = f"{node_id}::{js_key}"
                self.graph.add_generic_node(
                    js_id, 
                    {
                        "type": GraphNodeType.PDF_JAVASCRIPT.value, 
                        "key": js_key,
                        "parent_dict": acro_form,
                        "parent_key": js_key
                    }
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
                self._parse_action(field.AA, field_id, "AA", field, Name.AA)
            if Name.A in field:
                self._parse_action(field.A, field_id, "A", field, Name.A)
            for js_key in (Name.JS, Name.JavaScript):
                if js_key in field:
                    js_id = f"{field_id}::{js_key}"
                    self.graph.add_generic_node(
                        js_id, 
                        {
                            "type": GraphNodeType.PDF_JAVASCRIPT.value, 
                            "key": js_key,
                            "parent_dict": field,
                            "parent_key": js_key
                        }
                    )
                    self.graph.add_edge(field_id, js_id, EdgeType.PDF_REFERENCE)
            if Name.Kids in field:
                self._parse_fields(field.Kids, field_id)

    def _parse_action(self, action_dict: Dictionary, parent_id: str, action_type: str, parent_dict=None, parent_key=None):
        obj_gen = getattr(action_dict, 'objgen', (0, 0))
        
        if obj_gen != (0, 0):
            node_id = PdfNodeId.obj(obj_gen[0], obj_gen[1])
        else:
            node_id = f"{parent_id}::Action_{action_type}"
            
        if node_id in self._visited:
            self.graph.add_edge(parent_id, node_id, EdgeType.PDF_REFERENCE)
            return
            
        self._visited.add(node_id)
        
        self.graph.add_generic_node(
            node_id, 
            {
                "type": GraphNodeType.PDF_ACTION.value, 
                "key": action_type, 
                "obj": action_dict,
                "parent_dict": parent_dict,
                "parent_key": parent_key
            }
        )
        self.graph.add_edge(parent_id, node_id, EdgeType.PDF_REFERENCE)
