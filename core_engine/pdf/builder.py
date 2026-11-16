"""
pdf/builder.py
==============

Constructs a Dependency-Aware PackageGraph from a PDF document.
Focuses on high-level interactive elements (AcroForms, Actions, Annotations).
"""

import zlib
from typing import Any, Dict, Optional, Tuple, Set
from pikepdf import Pdf, Name, Dictionary, Array, Stream
from core_engine.core.entities import PackageGraph, EdgeType
from core_engine.core.threats.enums import GraphNodeType
from security import (
    MAX_PDF_STREAM_UNCOMPRESSED_BYTES,
    MAX_PDF_TOTAL_UNCOMPRESSED_BYTES,
    MAX_PDF_STREAM_COMPRESSION_RATIO,
    MAX_PDF_FILTER_CHAIN_LENGTH,
    MAX_PDF_XOBJECT_NESTING_DEPTH,
)

class PdfNodeId:
    @staticmethod
    def root() -> str:
        return "PDF::ROOT"

    @staticmethod
    def obj(obj_num: int, gen_num: int) -> str:
        return f"PDF::OBJ::{obj_num}_{gen_num}"

def check_font_sing_exploit(data: bytes) -> bool:
    """Detects TrueType/OpenType SFNT fonts carrying the CVE-2010-2883 SING table."""
    if len(data) < 28 or b"SING" not in data:
        return False
    version = data[:4]
    if version not in (b"\x00\x01\x00\x00", b"OTTO", b"true", b"typ1"):
        return False
    try:
        num_tables = int.from_bytes(data[4:6], byteorder="big")
        offset = 12
        for _ in range(num_tables):
            if offset + 16 > len(data):
                break
            tag = data[offset:offset+4]
            if tag == b"SING":
                return True
            offset += 16
    except Exception:
        pass
    return False

class PdfGraphBuilder:
    """Builds a PackageGraph from a pikepdf document."""

    def __init__(self, pdf: Pdf):
        self.pdf = pdf
        self.graph = PackageGraph()
        self._visited: set[str] = set()
        self._visited_xobjects: set[str] = set()
        self._total_uncompressed_bytes: int = 0

    def _inspect_stream_safely(self, obj: Stream) -> tuple[bool, bool, bytes, str]:
        """
        Inspects and decompresses a stream safely with strict limits to prevent
        Flate/decompression bombs from causing OOM crashes.
        Returns (is_safe, is_bomb, stream_bytes, error_message).
        """
        # 1. Filter Chaining Check
        filter_obj = obj.stream_dict.get(Name.Filter)
        if isinstance(filter_obj, Array) and len(filter_obj) > MAX_PDF_FILTER_CHAIN_LENGTH:
            return False, True, b"", f"Excessive filter chain length ({len(filter_obj)}) exceeds limit ({MAX_PDF_FILTER_CHAIN_LENGTH})"

        # 2. Declared Length Check (/DL)
        if Name.DL in obj.stream_dict:
            try:
                declared_dl = int(obj.stream_dict.DL)
                if declared_dl > MAX_PDF_STREAM_UNCOMPRESSED_BYTES:
                    return False, True, b"", f"Declared DecodedLength ({declared_dl}) exceeds ceiling ({MAX_PDF_STREAM_UNCOMPRESSED_BYTES})"
            except Exception:
                pass

        # 3. Raw Bytes Inspection
        try:
            raw_bytes = obj.read_raw_bytes()
        except Exception as exc:
            return False, False, b"", f"Failed to read raw stream: {exc}"

        raw_len = len(raw_bytes)

        # 4. Flate Streaming Ratio & Payload Guard
        is_flate = False
        if filter_obj == Name.FlateDecode:
            is_flate = True
        elif isinstance(filter_obj, Array) and Name.FlateDecode in filter_obj:
            is_flate = True

        if is_flate and raw_len > 0:
            d = zlib.decompressobj()
            decomp_bytes = bytearray()
            total_decomp = 0
            chunk_size = 65536

            for i in range(0, raw_len, chunk_size):
                chunk = raw_bytes[i:i + chunk_size]
                try:
                    out = d.decompress(chunk)
                except Exception as exc:
                    return False, False, b"", f"Corrupted Flate compression: {exc}"

                if out:
                    total_decomp += len(out)
                    if len(decomp_bytes) < 4096:
                        decomp_bytes.extend(out[:4096 - len(decomp_bytes)])

                    if total_decomp > MAX_PDF_STREAM_UNCOMPRESSED_BYTES:
                        return False, True, b"", f"Decompressed stream size ({total_decomp}) exceeds ceiling ({MAX_PDF_STREAM_UNCOMPRESSED_BYTES})"

                    if total_decomp > 500 * 1024 and (total_decomp / max(1, raw_len)) > MAX_PDF_STREAM_COMPRESSION_RATIO:
                        return False, True, b"", f"Compression ratio ({total_decomp / max(1, raw_len):.1f}:1) exceeds safety ceiling ({MAX_PDF_STREAM_COMPRESSION_RATIO}:1)"

                    if self._total_uncompressed_bytes + total_decomp > MAX_PDF_TOTAL_UNCOMPRESSED_BYTES:
                        return False, True, b"", f"Total uncompressed PDF bytes ({self._total_uncompressed_bytes + total_decomp}) exceeds document budget ({MAX_PDF_TOTAL_UNCOMPRESSED_BYTES})"

            try:
                tail = d.flush()
                if tail:
                    total_decomp += len(tail)
                    if len(decomp_bytes) < 4096:
                        decomp_bytes.extend(tail[:4096 - len(decomp_bytes)])
            except Exception:
                pass

        # Now that streaming safety is verified without OOM, perform full read_bytes for exact AST/magic checks
        try:
            stream_bytes = obj.read_bytes()
        except Exception as exc:
            err_str = str(exc).lower()
            if "unfilterable" in err_str or filter_obj in (Name.DCTDecode, Name.JPXDecode, Name.CCITTFaxDecode):
                stream_bytes = raw_bytes
            else:
                return False, False, b"", f"Decompression failure: {exc}"

        decomp_len = len(stream_bytes)
        if decomp_len > MAX_PDF_STREAM_UNCOMPRESSED_BYTES:
            return False, True, b"", f"Decompressed size ({decomp_len}) exceeds ceiling ({MAX_PDF_STREAM_UNCOMPRESSED_BYTES})"

        if decomp_len > 500 * 1024 and (decomp_len / max(1, raw_len)) > MAX_PDF_STREAM_COMPRESSION_RATIO:
            return False, True, b"", f"Compression ratio ({decomp_len / max(1, raw_len):.1f}:1) exceeds ceiling ({MAX_PDF_STREAM_COMPRESSION_RATIO}:1)"

        if self._total_uncompressed_bytes + decomp_len > MAX_PDF_TOTAL_UNCOMPRESSED_BYTES:
            return False, True, b"", f"Cumulative uncompressed bytes ({self._total_uncompressed_bytes + decomp_len}) exceeds budget ({MAX_PDF_TOTAL_UNCOMPRESSED_BYTES})"

        self._total_uncompressed_bytes += decomp_len
        return True, False, stream_bytes, ""

    def _parse_xobjects(
        self,
        xobjects: Dictionary,
        parent_id: str,
        current_depth: int = 1,
        ancestor_path: tuple[str, ...] = ()
    ):
        """
        Recursively parses /Resources /XObject dictionaries.
        Enforces maximum nesting depth and detects cyclic references.
        """
        for xname, xobj in xobjects.items():
            if not isinstance(xobj, Stream):
                continue

            obj_gen = getattr(xobj, 'objgen', (0, 0))
            if obj_gen != (0, 0):
                node_id = PdfNodeId.obj(obj_gen[0], obj_gen[1])
            else:
                node_id = f"{parent_id}::XObject_{str(xname)}"

            # 1. Cycle Detection
            if node_id in ancestor_path:
                cycle_id = f"{node_id}::Cycle"
                if cycle_id not in self.graph.generic_nodes:
                    self.graph.add_generic_node(
                        cycle_id,
                        {
                            "type": GraphNodeType.PDF_DICTIONARY.value,
                            "key": "xobject_cycle_detected",
                            "obj": xobj,
                            "parent_dict": xobjects,
                            "parent_key": xname,
                            "depth": current_depth,
                        }
                    )
                if (parent_id, cycle_id, EdgeType.PDF_REFERENCE) not in self.graph._edge_keys:
                    self.graph.add_edge(parent_id, cycle_id, EdgeType.PDF_REFERENCE)
                continue

            # 2. Maximum Depth Ceiling
            if current_depth > MAX_PDF_XOBJECT_NESTING_DEPTH:
                depth_id = f"{node_id}::DepthExceeded"
                if depth_id not in self.graph.generic_nodes:
                    self.graph.add_generic_node(
                        depth_id,
                        {
                            "type": GraphNodeType.PDF_DICTIONARY.value,
                            "key": "xobject_depth_exceeded",
                            "obj": xobj,
                            "parent_dict": xobjects,
                            "parent_key": xname,
                            "depth": current_depth,
                        }
                    )
                if (parent_id, depth_id, EdgeType.PDF_REFERENCE) not in self.graph._edge_keys:
                    self.graph.add_edge(parent_id, depth_id, EdgeType.PDF_REFERENCE)
                continue

            already_visited = node_id in self._visited_xobjects
            self._visited_xobjects.add(node_id)

            # Check if Form XObject (/Subtype /Form)
            if Name.Subtype in xobj and xobj.Subtype == Name.Form:
                if node_id not in self.graph.generic_nodes:
                    self.graph.add_generic_node(
                        node_id,
                        {
                            "type": GraphNodeType.PDF_DICTIONARY.value,
                            "obj": xobj,
                            "parent_dict": xobjects,
                            "parent_key": xname,
                            "depth": current_depth,
                        }
                    )
                if (parent_id, node_id, EdgeType.PDF_REFERENCE) not in self.graph._edge_keys:
                    self.graph.add_edge(parent_id, node_id, EdgeType.PDF_REFERENCE)

                if not already_visited and Name.Resources in xobj:
                    sub_res = xobj.Resources
                    if isinstance(sub_res, Dictionary) and Name.XObject in sub_res:
                        sub_xobjs = sub_res.XObject
                        if isinstance(sub_xobjs, Dictionary):
                            self._parse_xobjects(
                                sub_xobjs,
                                node_id,
                                current_depth=current_depth + 1,
                                ancestor_path=(*ancestor_path, node_id)
                            )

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
        
        # Iterate over pages for annotations, actions, and XObjects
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

            if Name.Resources in page and isinstance(page.Resources, Dictionary):
                if Name.XObject in page.Resources and isinstance(page.Resources.XObject, Dictionary):
                    self._parse_xobjects(page.Resources.XObject, page_id, current_depth=1, ancestor_path=(page_id,))
                
        # --- Strict Stream Validation Pass ---
        # Attackers hide buffer overflow payloads in malformed streams or decompression bombs.
        safe_stream_types = {
            Name.XObject,
            Name.Font,
            Name.FontDescriptor,
            Name.ObjStm,
            Name.XRef,
            Name.Metadata,
            Name.CMap,
            Name.Encoding,
            Name.Stream,  # Embedded TrueType/OpenType font programs (e.g., /FontFile2 with /Length1)
            Name.ColorSpace,
            Name.Pattern,
            Name.Halftone,
        }
        
        for obj in self.pdf.objects:
            if isinstance(obj, Stream):
                if hasattr(obj, 'objgen'):
                    stream_id = PdfNodeId.obj(obj.objgen[0], obj.objgen[1])
                else:
                    stream_id = f"PDF::Stream_{id(obj)}"
                    
                def set_or_update_stream_node(node_type_val, key_val, err_val=None):
                    if stream_id in self.graph.generic_nodes:
                        data = self.graph.generic_nodes[stream_id]
                        data["type"] = node_type_val
                        data["key"] = key_val
                        data["obj"] = obj
                        if err_val:
                            data["error"] = err_val
                    else:
                        node_data = {
                            "type": node_type_val,
                            "obj": obj,
                            "key": key_val,
                        }
                        if err_val:
                            node_data["error"] = err_val
                        self.graph.add_generic_node(stream_id, node_data)
                        self.graph.add_edge(PdfNodeId.root(), stream_id, EdgeType.PDF_REFERENCE)

                # 1. Structural Decompression & Bomb Validation
                is_safe, is_bomb, stream_bytes, error_msg = self._inspect_stream_safely(obj)
                if not is_safe:
                    set_or_update_stream_node(
                        GraphNodeType.PDF_MALFORMED_STREAM.value,
                        "decompression_bomb" if is_bomb else "malformed_stream",
                        error_msg
                    )
                    continue # Skip type validation if it's already malformed

                # 2. Deep Magic Byte Inspection (Polyglot Detection)
                # Check if the uncompressed bytes start with known executable headers
                if stream_bytes.startswith(b"MZ") or stream_bytes.startswith(b"\x7fELF") or stream_bytes.startswith(b"PK\x03\x04"):
                    set_or_update_stream_node(
                        GraphNodeType.PDF_MASQUERADING_EXECUTABLE.value,
                        "masquerading_executable"
                    )
                    continue # Skip structural validation, it's already flagged for destruction

                # 3. Font Stream Vulnerability Inspection (CVE-2010-2883 SING Table)
                if check_font_sing_exploit(stream_bytes):
                    set_or_update_stream_node(
                        GraphNodeType.PDF_FONT_EXPLOIT.value,
                        "cve_2010_2883_sing",
                        "Font stream contains exploit-bearing SING table (CVE-2010-2883)"
                    )
                    continue

                # 4. Strict Stream Type Allowlist (Positive Selection)
                # If a stream has NO /Type, it's typically a valid Page Content stream.
                if Name.Type in obj:
                    stream_type = obj.Type
                    is_font_stream = (
                        (Name.Length1 in obj) or 
                        (Name.Length2 in obj) or 
                        (Name.Length3 in obj) or 
                        (Name.Subtype in obj and obj.Subtype in (Name("/CIDFontType0C"), Name("/OpenType"), Name("/Type1C")))
                    )
                    if stream_type not in safe_stream_types and not is_font_stream:
                        # This stream has a /Type that is not strictly allowed (e.g. /EmbeddedFile, /JavaScript)
                        set_or_update_stream_node(
                            GraphNodeType.PDF_UNKNOWN_STREAM.value,
                            "unknown_stream"
                        )
                    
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
                {
                    "type": GraphNodeType.PDF_STREAM.value,
                    "key": str(Name.XFA),
                    "obj": acro_form.XFA,
                    "parent_dict": acro_form,
                    "parent_key": Name.XFA
                }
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
