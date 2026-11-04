"""
pdf/writer.py
=============

Reconstructs the PDF from the ExecutionPlan.
Enforces strict low-level grammar enforcement, font stream disarmament (CVE-2010-2883),
and interactive form flattener policy during reconstruction.
"""

import math
import re
import struct
from pikepdf import (
    Pdf, Name, Dictionary, Array, Stream, String, Operator,
    parse_content_stream, unparse_content_stream, ContentStreamInstruction
)
from core_engine.core.transformation.execution_plan import ExecutionPlan, OperationType
from core_engine.core.entities import PackageGraph

URL_DEFANG_REGEX = re.compile(r'(?i)\b(?:https?://|www\.)[^\s()<>\[\]{}]+')


def neutralize_tj_array(array: Array) -> tuple[bool, Array]:
    """
    Scans a TJ array for URL patterns and inserts zero-width space (\u200B)
    to disrupt viewer client-side regex auto-linking while preserving visual appearance.
    """
    full_str = ""
    char_map = []  # (item_index, offset_within_item)

    for idx, item in enumerate(array):
        if isinstance(item, (str, bytes, String)):
            s = str(item)
            for offset in range(len(s)):
                char_map.append((idx, offset))
            full_str += s

    matches = list(URL_DEFANG_REGEX.finditer(full_str))
    if not matches:
        return False, array

    new_items = list(array)
    for m in reversed(matches):
        prefix = m.group().lower()
        prefix_len = 4 if prefix.startswith("www.") else (8 if prefix.startswith("https://") else 7)
        insert_pos = m.start() + min(prefix_len, len(m.group()))
        if insert_pos < len(char_map):
            target_idx, target_offset = char_map[insert_pos]
            target_item = new_items[target_idx]
            s = str(target_item)
            new_s = s[:target_offset] + "\u200b" + s[target_offset:]
            new_items[target_idx] = String(new_s)
        elif char_map:
            last_idx = char_map[-1][0]
            new_items[last_idx] = String(str(new_items[last_idx]) + "\u200b")

    return True, Array(new_items)


def neutralize_string_item(item) -> tuple[bool, any]:
    """
    Scans a literal string item from Tj, ', or \" operators for URL patterns
    and inserts zero-width space (\u200B) to disrupt auto-linking.
    """
    if not isinstance(item, (str, bytes, String)):
        return False, item

    s = str(item)
    matches = list(URL_DEFANG_REGEX.finditer(s))
    if not matches:
        return False, item

    for m in reversed(matches):
        prefix = m.group().lower()
        prefix_len = 4 if prefix.startswith("www.") else (8 if prefix.startswith("https://") else 7)
        insert_pos = m.start() + min(prefix_len, len(m.group()))
        s = s[:insert_pos] + "\u200b" + s[insert_pos:]

    return True, String(s)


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

        # 5. Clean up inert orphan Link annotations that have no action (/A) or destination (/Dest)
        for page in self.pdf.pages:
            if Name.Annots in page:
                try:
                    clean_annots = [
                        a for a in page.Annots
                        if not (isinstance(a, Dictionary) and a.get(Name.Subtype) == Name.Link and Name.A not in a and Name.Dest not in a)
                    ]
                    if len(clean_annots) == 0:
                        del page.Annots
                    elif len(clean_annots) < len(page.Annots):
                        page.Annots = Array(clean_annots)
                except Exception:
                    pass

        # 6. Neutralize plain-text URL strings in content streams (Technique 1: Zero-Width Space Disruption)
        # Prevents client-side PDF viewer regexes (Acrobat/Chrome/Edge) from auto-linkifying plain text
        for page in self.pdf.pages:
            if Name.Contents not in page:
                continue
            try:
                insts = list(parse_content_stream(page))
                page_changed = False
                for idx, (operands, op) in enumerate(insts):
                    op_str = str(op)
                    if op_str == "TJ":
                        if operands and isinstance(operands[0], Array):
                            ch, new_arr = neutralize_tj_array(operands[0])
                            if ch:
                                new_ops = list(operands)
                                new_ops[0] = new_arr
                                insts[idx] = ContentStreamInstruction(new_ops, op)
                                page_changed = True
                    elif op_str in ("Tj", "'"):
                        if operands and len(operands) > 0:
                            ch, new_str = neutralize_string_item(operands[0])
                            if ch:
                                new_ops = list(operands)
                                new_ops[0] = new_str
                                insts[idx] = ContentStreamInstruction(new_ops, op)
                                page_changed = True
                    elif op_str == '"':
                        if operands and len(operands) >= 3:
                            ch, new_str = neutralize_string_item(operands[2])
                            if ch:
                                new_ops = list(operands)
                                new_ops[2] = new_str
                                insts[idx] = ContentStreamInstruction(new_ops, op)
                                page_changed = True
                if page_changed:
                    page.Contents = self.pdf.make_stream(unparse_content_stream(insts))
            except Exception:
                pass

    def write(self, output_path: str):
        """Saves the reconstructed PDF."""
        # Enforce strict grammar before final save
        self.enforce_grammar_and_flatten()
        
        # pikepdf automatically drops unreferenced objects on save,
        # providing implicit topological garbage collection!
        self.pdf.save(output_path)
