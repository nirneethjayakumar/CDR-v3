"""
pdf/writer.py
=============

Reconstructs the PDF from the ExecutionPlan.
Enforces strict low-level grammar enforcement, font stream disarmament (CVE-2010-2883),
and interactive form flattener policy during reconstruction.
"""

import math
import struct
from pikepdf import Pdf, Name, Dictionary, Array, Stream
from core_engine.core.transformation.execution_plan import ExecutionPlan, OperationType
from core_engine.core.entities import PackageGraph


def disarm_font_stream_bytes(raw_bytes: bytes) -> tuple[bool, bytes]:
    """
    Surgically disarms TrueType/OpenType font streams carrying CVE-2010-2883 SING table
    exploits by stripping the SING table from the table directory, recalculating binary
    search parameters, and zeroing out the exploit payload.
    Returns (was_disarmed, clean_bytes).
    """
    if len(raw_bytes) < 28 or b"SING" not in raw_bytes:
        return False, raw_bytes

    version = raw_bytes[:4]
    if version not in (b"\x00\x01\x00\x00", b"OTTO", b"true", b"typ1"):
        return False, raw_bytes

    try:
        num_tables = struct.unpack(">H", raw_bytes[4:6])[0]
        records = []
        sing_offset = None
        sing_length = None
        has_sing = False
        offset = 12

        for _ in range(num_tables):
            if offset + 16 > len(raw_bytes):
                break
            tag, chk, tbl_off, tbl_len = struct.unpack(">4sIII", raw_bytes[offset:offset+16])
            if tag == b"SING":
                has_sing = True
                sing_offset = tbl_off
                sing_length = tbl_len
            else:
                records.append((tag, chk, tbl_off, tbl_len))
            offset += 16

        if not has_sing:
            return False, raw_bytes

        new_num_tables = len(records)
        p = 2 ** int(math.floor(math.log2(new_num_tables))) if new_num_tables > 0 else 0
        search_range = p * 16
        entry_selector = int(math.log2(p)) if p > 0 else 0
        range_shift = (new_num_tables * 16) - search_range

        header = struct.pack(">4sHHHH", version, new_num_tables, search_range, entry_selector, range_shift)
        table_dir = b"".join(struct.pack(">4sIII", t, c, o, l) for t, c, o, l in records)

        data_copy = bytearray(raw_bytes)

        # Zero out old table directory region
        for i in range(12, 12 + (num_tables * 16)):
            if i < len(data_copy):
                data_copy[i] = 0

        # Write new header and table directory
        new_prefix = header + table_dir
        data_copy[:len(new_prefix)] = new_prefix

        # Zero out the SING payload bytes so static YARA/AV signatures match nothing
        if sing_offset is not None and sing_length is not None:
            end_pos = min(len(data_copy), sing_offset + sing_length)
            for i in range(sing_offset, end_pos):
                data_copy[i] = 0

        return True, bytes(data_copy)
    except Exception:
        return False, raw_bytes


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
                    node_type = node.get("type")
                    
                    # 1. Surgical Disarmament of Font Exploits (CVE-2010-2883)
                    if node_type == "pdf_font_exploit":
                        stream_obj = node.get("obj")
                        if stream_obj is not None:
                            try:
                                raw_bytes = stream_obj.read_bytes()
                                disarmed, clean_bytes = disarm_font_stream_bytes(raw_bytes)
                                if disarmed:
                                    stream_obj.write(clean_bytes)
                                    if Name.Length1 in stream_obj.stream_dict:
                                        stream_obj.stream_dict[Name.Length1] = len(clean_bytes)
                                else:
                                    stream_obj.write(b"")
                            except Exception:
                                stream_obj.write(b"")
                                
                    # 2. Malformed streams, bombs, or unknown types
                    elif node_type in ("pdf_malformed_stream", "pdf_unknown_stream", "pdf_masquerading_executable"):
                        stream_obj = node.get("obj")
                        if stream_obj is not None:
                            try:
                                stream_obj.write(b"")
                            except Exception:
                                pass

                    # 3. Standard topological deletion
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
        This mitigates low-level exploits that hide in unmapped streams or interactive elements.
        """
        # 1. Strip residual AutoActions from catalog and pages
        if Name.AA in self.pdf.Root:
            del self.pdf.Root.AA
        if Name.OpenAction in self.pdf.Root:
            del self.pdf.Root.OpenAction

        for page in self.pdf.pages:
            if Name.AA in page:
                del page.AA

        # 2. Hardening AcroForm fields & AutoActions
        if Name.AcroForm in self.pdf.Root:
            acro_form = self.pdf.Root.AcroForm

            # Remove dynamic XFA
            if Name.XFA in acro_form:
                del acro_form[Name.XFA]

            # Remove calculation order array which can invoke scripts
            if Name.CO in acro_form:
                del acro_form[Name.CO]

            # Remove document-level form actions and direct JS
            if Name.AA in acro_form:
                del acro_form[Name.AA]
            for js_key in (Name.JS, Name.JavaScript):
                if js_key in acro_form:
                    del acro_form[js_key]

            # Recursively scrub executable triggers from fields
            def scrub_field(field):
                if not isinstance(field, Dictionary):
                    return
                for act_key in (Name.AA, Name.A, Name.JS, Name.JavaScript):
                    if act_key in field:
                        del field[act_key]
                if Name.Kids in field and isinstance(field.Kids, Array):
                    for kid in field.Kids:
                        scrub_field(kid)

            has_valid_fields = False
            if Name.Fields in acro_form and isinstance(acro_form.Fields, Array):
                for fld in list(acro_form.Fields):
                    scrub_field(fld)
                has_valid_fields = len(acro_form.Fields) > 0

            # If AcroForm has no fields, delete Root.AcroForm completely
            if not has_valid_fields:
                del self.pdf.Root.AcroForm
            else:
                acro_form[Name.NeedAppearances] = True

        # 3. Sweep all objects for residual SING font tables (defense-in-depth)
        for obj in self.pdf.objects:
            if isinstance(obj, Stream) and (
                Name.Length1 in obj.stream_dict or
                Name.FontFile2 in obj.stream_dict or
                Name.FontFile3 in obj.stream_dict or
                obj.stream_dict.get(Name.Type) in (Name.Font, Name.Stream)
            ):
                try:
                    raw_b = obj.read_bytes()
                    if b"SING" in raw_b:
                        disarmed, clean_b = disarm_font_stream_bytes(raw_b)
                        if disarmed:
                            obj.write(clean_b)
                except Exception:
                    pass

        # 4. Scrub Document Metadata (Info Dictionary)
        # Attackers often hide malicious URLs in metadata which triggers AV heuristics
        if self.pdf.docinfo:
            for key in list(self.pdf.docinfo.keys()):
                del self.pdf.docinfo[key]

    def write(self, output_path: str):
        """Saves the reconstructed PDF."""
        # Enforce strict grammar before final save
        self.enforce_grammar_and_flatten()
        
        # pikepdf automatically drops unreferenced objects on save,
        # providing implicit topological garbage collection!
        self.pdf.save(output_path)
