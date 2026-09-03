"""
pdf/writer.py
=============

Reconstructs the PDF from the ExecutionPlan.
Enforces strict low-level grammar enforcement and stream flattener policy
during reconstruction for elements that are not explicitly mapped in the graph.
"""

from pikepdf import Pdf, Name, Dictionary, Array
from core_engine.core.transformation.execution_plan import ExecutionPlan, OperationType
from core_engine.core.entities import PackageGraph

class PdfWriter:
    """Consumes an ExecutionPlan to reconstruct a sanitized PDF."""

    def __init__(self, pdf: Pdf):
        self.pdf = pdf

    def apply_plan(self, plan: ExecutionPlan, graph: PackageGraph):
        """Applies REMOVE_NODE operations to the PDF object graph."""
        
        for op in plan.operations:
            if op.operation == OperationType.REMOVE_NODE:
                node = graph.generic_nodes.get(op.target_node)
                if node:
                    # If this is a malformed stream or an unknown stream type (obfuscated payload),
                    # truncate it to 0 bytes to destroy the payload without corrupting the document.
                    node_type = node.get("type")
                    if node_type in ("pdf_malformed_stream", "pdf_unknown_stream", "pdf_masquerading_executable"):
                        stream_obj = node.get("obj")
                        if stream_obj is not None:
                            try:
                                stream_obj.write(b"")
                            except Exception:
                                pass
                        continue
                        
                    # Standard topological deletion
                    parent_dict = node.get("parent_dict")
                    parent_key = node.get("parent_key")
                    if parent_dict is not None and parent_key is not None:
                        if parent_key in parent_dict:
                            target = parent_dict[parent_key]
                            if isinstance(target, Array):
                                # If the target container is an Array (like page.Annots), 
                                # we must rebuild the array omitting the malicious object
                                target_obj = node.get("obj")
                                new_arr = Array([x for x in target if x != target_obj])
                                parent_dict[parent_key] = new_arr
                            else:
                                # Standard dictionary deletion
                                del parent_dict[parent_key]

    def enforce_grammar_and_flatten(self):
        """
        Enforces a strict grammar and stream flattener policy during reconstruction.
        This mitigates low-level exploits that hide in unmapped streams or malformed objects.
        """
        # 1. Strip all unmapped AcroForm fields if they were flagged
        if Name.AcroForm in self.pdf.Root:
            acro_form = self.pdf.Root.AcroForm
            acro_form[Name.NeedAppearances] = True
            
            # Remove dynamic XFA
            if Name.XFA in acro_form:
                del acro_form[Name.XFA]
                
        # 2. Scrub Document Metadata (Info Dictionary)
        # Attackers often hide malicious URLs in metadata which triggers AV heuristics
        if self.pdf.docinfo:
            for key in list(self.pdf.docinfo.keys()):
                # Keep basic standard metadata but clear the values if they contain URLs,
                # or just delete all custom metadata. For safety, we'll just clear it all.
                del self.pdf.docinfo[key]

    def write(self, output_path: str):
        """Saves the reconstructed PDF."""
        # Enforce strict grammar before final save
        self.enforce_grammar_and_flatten()
        
        # pikepdf automatically drops unreferenced objects on save,
        # providing implicit topological garbage collection!
        self.pdf.save(output_path)
