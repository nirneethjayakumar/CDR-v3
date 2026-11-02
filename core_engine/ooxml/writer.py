"""Deterministic execution of immutable OOXML reconstruction plans."""

from dataclasses import dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Dict, Tuple
import os
import zipfile
import xml.etree.ElementTree as ET

from core_engine.core.entities import EdgeType
from core_engine.core.exceptions import ReconstructionError
from core_engine.core.transformation.execution_plan import ExecutionPlan, OperationType, PlanOperation


CONTENT_TYPES_PART = "[Content_Types].xml"
CONTENT_TYPES_NAMESPACE = "http://schemas.openxmlformats.org/package/2006/content-types"
RELATIONSHIPS_NAMESPACE = "http://schemas.openxmlformats.org/package/2006/relationships"
OFFICE_RELATIONSHIPS_NAMESPACE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"

# Canonical OpenXML namespaces
CANONICAL_NAMESPACES = {
    "w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
    "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
    "m": "http://schemas.openxmlformats.org/officeDocument/2006/math",
    "v": "urn:schemas-microsoft-com:vml",
    "wp": "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing",
    "w10": "urn:schemas-microsoft-com:office:word",
    "a": "http://schemas.openxmlformats.org/drawingml/2006/main",
    "pic": "http://schemas.openxmlformats.org/drawingml/2006/picture",
    "c": "http://schemas.openxmlformats.org/drawingml/2006/chart",
    "dgm": "http://schemas.openxmlformats.org/drawingml/2006/diagram",
    "lc": "http://schemas.openxmlformats.org/drawingml/2006/lockedCanvas",
    "w14": "http://schemas.microsoft.com/office/word/2010/wordml",
    "w15": "http://schemas.microsoft.com/office/word/2012/wordml",
    "w16": "http://schemas.microsoft.com/office/word/2018/wordml/cex",
    "w16cid": "http://schemas.microsoft.com/office/word/2016/wordml/cid",
    "w16se": "http://schemas.microsoft.com/office/word/2015/wordml/symex",
    "w16cex": "http://schemas.microsoft.com/office/word/2018/wordml/cex",
    "w16sdtdh": "http://schemas.microsoft.com/office/word/2020/wordml/sdtdatahash",
    "wp14": "http://schemas.microsoft.com/office/word/2010/wordprocessingDrawing",
    "wps": "http://schemas.microsoft.com/office/word/2010/wordprocessingShape",
    "wpg": "http://schemas.microsoft.com/office/word/2010/wordprocessingGroup",
    "o": "urn:schemas-microsoft-com:office:office",
    "cx": "http://schemas.microsoft.com/office/drawing/2014/chartex",
    "mc": "http://schemas.openxmlformats.org/markup-compatibility/2006",
    "p": "http://schemas.openxmlformats.org/presentationml/2006/main",
    "x": "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
    "x14": "http://schemas.microsoft.com/office/spreadsheetml/2009/9/main",
    "x15": "http://schemas.microsoft.com/office/spreadsheetml/2010/11/main",
    "xr": "http://schemas.microsoft.com/office/spreadsheetml/2014/revision",
    "xr6": "http://schemas.microsoft.com/office/spreadsheetml/2016/revision6",
    "xr10": "http://schemas.microsoft.com/office/spreadsheetml/2016/revision10",
    "xr2": "http://schemas.microsoft.com/office/spreadsheetml/2015/revision2",
    "b": "http://schemas.openxmlformats.org/officeDocument/2006/bibliography",
}

for _prefix, _uri in CANONICAL_NAMESPACES.items():
    try:
        ET.register_namespace(_prefix, _uri)
    except Exception:
        pass


@dataclass
class _PackageEntry:
    data: bytes
    compression: int
    external_attr: int


class PackageEditor:
    """Editable in-memory package representation owned exclusively by Writer."""

    def __init__(self, entries: Dict[str, _PackageEntry]) -> None:
        self.entries = entries
        self.parts = PartEditor(self)
        self.relationships = RelationshipEditor(self)
        self.content_types = ContentTypeEditor(self)
        self._xml_cache: Dict[str, ET.Element] = {}
        self._xml_dirty: set[str] = set()

    @classmethod
    def load(cls, package_path: Path) -> "PackageEditor":
        try:
            from security import inspect_zip_archive
            inspect_zip_archive(package_path)
            with zipfile.ZipFile(package_path, "r") as archive:
                entries = {
                    info.filename: _PackageEntry(
                        archive.read(info.filename), info.compress_type, info.external_attr
                    )
                    for info in archive.infolist()
                    if not info.is_dir()
                }
        except Exception as error:
            raise ReconstructionError(f"Cannot load OOXML package {package_path}: {error}") from error
        return cls(entries)

    def require_entry(self, name: str) -> _PackageEntry:
        try:
            return self.entries[name]
        except KeyError as error:
            raise ReconstructionError(f"Execution-plan target is absent from package: {name}") from error

    def remove_entry(self, name: str) -> None:
        self.require_entry(name)
        del self.entries[name]
        self._xml_cache.pop(name, None)
        self._xml_dirty.discard(name)

    def read_xml(self, name: str) -> ET.Element:
        if name in self._xml_cache:
            return self._xml_cache[name]
        entry = self.require_entry(name)
        try:
            import re
            try:
                raw_text = entry.data.decode("utf-8", errors="ignore")
                for prefix, uri in re.findall(r'xmlns:([a-zA-Z0-9_-]+)="([^"]+)"', raw_text):
                    ET.register_namespace(prefix, uri)
            except Exception:
                pass
            from security import safe_parse_xml
            root = safe_parse_xml(entry.data)
            if b"AlternateContent" in entry.data and not name.endswith(".rels") and name != CONTENT_TYPES_PART:
                from core_engine.ooxml.mce_processor import MCEProcessor
                root = MCEProcessor().evaluate_and_restructure(root, entry.data)
            self._xml_cache[name] = root
            return root
        except Exception as error:
            raise ReconstructionError(f"Cannot edit malformed or unsafe XML package part '{name}': {error}") from error

    def write_xml(self, name: str, root: ET.Element) -> None:
        self._xml_cache[name] = root
        self._xml_dirty.add(name)

    def flush(self) -> None:
        """Serialize modified XML trees back to entries in a single pass."""
        import re

        # Normalize macro-enabled content types to standard canonical types
        macro_to_clean_types = {
            "application/vnd.ms-excel.sheet.macroEnabled.main+xml": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
            "application/vnd.ms-excel.template.macroEnabled.main+xml": "application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml",
            "application/vnd.ms-word.document.macroEnabled.main+xml": "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
            "application/vnd.ms-word.template.macroEnabledTemplate.main+xml": "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml",
            "application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml": "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
            "application/vnd.ms-powerpoint.slideshow.macroEnabled.main+xml": "application/vnd.openxmlformats-officedocument.presentationml.slideshow.main+xml",
            "application/vnd.ms-powerpoint.template.macroEnabled.main+xml": "application/vnd.openxmlformats-officedocument.presentationml.template.main+xml",
        }

        if CONTENT_TYPES_PART in self.entries:
            try:
                ct_root = self.read_xml(CONTENT_TYPES_PART)
                ct_modified = False
                for override in ct_root.findall(f"{{{CONTENT_TYPES_NAMESPACE}}}Override"):
                    curr_ct = override.attrib.get("ContentType", "")
                    if curr_ct in macro_to_clean_types:
                        override.attrib["ContentType"] = macro_to_clean_types[curr_ct]
                        ct_modified = True
                if ct_modified:
                    self.write_xml(CONTENT_TYPES_PART, ct_root)
            except Exception:
                pass

        for name in list(self._xml_dirty):
            if name in self.entries and name in self._xml_cache:
                root = self._xml_cache[name]
                orig_xml_decl = b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
                orig_xmlns = []
                try:
                    raw_text = self.entries[name].data.decode("utf-8", errors="ignore")
                    if raw_text.startswith("<?xml"):
                        decl_end = raw_text.find("?>")
                        if decl_end != -1:
                            orig_xml_decl = (raw_text[:decl_end + 2] + "\n").encode("utf-8")
                    orig_xmlns = re.findall(r'xmlns:[a-zA-Z0-9_-]+="[^"]+"', raw_text)
                except Exception:
                    pass

                if name.endswith(".rels"):
                    ET.register_namespace("", RELATIONSHIPS_NAMESPACE)
                elif name == CONTENT_TYPES_PART:
                    ET.register_namespace("", CONTENT_TYPES_NAMESPACE)
                elif name.startswith("xl/"):
                    # Excel (SpreadsheetML) strictly expects the default namespace to be unprefixed
                    ET.register_namespace("", "http://schemas.openxmlformats.org/spreadsheetml/2006/main")
                    ET.register_namespace("r", OFFICE_RELATIONSHIPS_NAMESPACE)
                    ET.register_namespace("mc", "http://schemas.openxmlformats.org/markup-compatibility/2006")
                    ET.register_namespace("x14", "http://schemas.microsoft.com/office/spreadsheetml/2009/9/main")
                    ET.register_namespace("x14ac", "http://schemas.microsoft.com/office/spreadsheetml/2009/9/ac")
                    ET.register_namespace("x15", "http://schemas.microsoft.com/office/spreadsheetml/2010/11/main")
                    ET.register_namespace("xr", "http://schemas.microsoft.com/office/spreadsheetml/2014/revision")
                    ET.register_namespace("xr6", "http://schemas.microsoft.com/office/spreadsheetml/2016/revision6")
                    ET.register_namespace("xr10", "http://schemas.microsoft.com/office/spreadsheetml/2016/revision10")
                    ET.register_namespace("xr2", "http://schemas.microsoft.com/office/spreadsheetml/2015/revision2")
                elif name.startswith("word/"):
                    ET.register_namespace("w", "http://schemas.openxmlformats.org/wordprocessingml/2006/main")
                    ET.register_namespace("r", OFFICE_RELATIONSHIPS_NAMESPACE)
                    for prefix, uri in CANONICAL_NAMESPACES.items():
                        try:
                            ET.register_namespace(prefix, uri)
                        except Exception:
                            pass
                elif name.startswith("ppt/"):
                    ET.register_namespace("p", "http://schemas.openxmlformats.org/presentationml/2006/main")
                    ET.register_namespace("r", OFFICE_RELATIONSHIPS_NAMESPACE)
                    ET.register_namespace("a", "http://schemas.openxmlformats.org/drawingml/2006/main")
                    for prefix, uri in CANONICAL_NAMESPACES.items():
                        try:
                            ET.register_namespace(prefix, uri)
                        except Exception:
                            pass
                else:
                    for prefix, uri in CANONICAL_NAMESPACES.items():
                        try:
                            ET.register_namespace(prefix, uri)
                        except Exception:
                            pass
                try:
                    raw_text = self.entries[name].data.decode("utf-8", errors="ignore")
                    for prefix, uri in re.findall(r'xmlns:([a-zA-Z0-9_-]+)="([^"]+)"', raw_text):
                        if name.startswith("xl/") and prefix == "x":
                            continue
                        try:
                            ET.register_namespace(prefix, uri)
                        except Exception:
                            pass
                except Exception:
                    pass
                        
                out_body = ET.tostring(root, encoding="utf-8", xml_declaration=False).decode("utf-8")
                
                # Restore missing namespaces to the root tag to prevent 'unreadable content' schema validation errors
                if orig_xmlns:
                    out_xmlns = set(re.findall(r'xmlns:[a-zA-Z0-9_-]+="[^"]+"', out_body))
                    missing_xmlns = set(orig_xmlns) - out_xmlns
                    if name.startswith("xl/"):
                        missing_xmlns = {x for x in missing_xmlns if not x.startswith('xmlns:x="')}
                    if missing_xmlns:
                        first_tag_end = out_body.find(">")
                        if first_tag_end != -1:
                            idx = first_tag_end - 1 if out_body[first_tag_end - 1] == "/" else first_tag_end
                            injected = " " + " ".join(sorted(missing_xmlns))
                            out_body = out_body[:idx] + injected + out_body[idx:]
                
                self.entries[name].data = orig_xml_decl + out_body.encode("utf-8")
        self._xml_dirty.clear()


class PartEditor:
    """Applies package-part operations without interpreting Office semantics."""

    def __init__(self, package: PackageEditor) -> None:
        self._package = package

    def remove(self, node_id: str) -> None:
        self._package.remove_entry(_part_name(node_id))


class RelationshipEditor:
    """Edits OPC relationship definitions addressed by canonical relationship IDs."""

    def __init__(self, package: PackageEditor) -> None:
        self._package = package

    def remove_part(self, node_id: str) -> None:
        self._package.remove_entry(_relationship_part_name(node_id))

    def remove_relationship(self, node_id: str) -> None:
        rels_name, relationship_id = _relationship_address(node_id)
        if rels_name not in self._package.entries:
            return
        root = self._package.read_xml(rels_name)
        relationship = next(
            (element for element in root.findall(f"{{{RELATIONSHIPS_NAMESPACE}}}Relationship")
             if element.attrib.get("Id") == relationship_id),
            None,
        )
        if relationship is not None:
            root.remove(relationship)
            self._package.write_xml(rels_name, root)

    def remove_inline_reference(self, operation: PlanOperation) -> None:
        metadata = operation.metadata_view
        source_part = metadata.get("source_part")
        relationship_id = metadata.get("relationship_id")
        if not source_part or not relationship_id:
            raise ReconstructionError(
                "Inline-reference removal requires source_part and relationship_id operation metadata"
            )
        if source_part not in self._package.entries:
            return
        root = self._package.read_xml(source_part)
        target_prefix = f"{{{OFFICE_RELATIONSHIPS_NAMESPACE}}}"
        parent_map = {c: p for p in root.iter() for c in p}

        modified = False
        for elem in list(root.iter()):
            for attr, val in list(elem.attrib.items()):
                if val == relationship_id and (
                    attr.startswith(target_prefix)
                    or attr.endswith("}id")
                    or attr.endswith("}relid")
                    or attr == "r:id"
                ):
                    modified = True
                    tag_local = elem.tag.split("}")[-1] if "}" in elem.tag else elem.tag
                    parent = parent_map.get(elem)

                    if tag_local == "hyperlink" and parent is not None:
                        # Check if this is Word (contains w:r children) or Excel/PowerPoint (standalone hyperlink)
                        if any(c.tag.endswith("}r") or c.tag == "r" for c in elem):
                            # Word: unwrap hyperlink runs to preserve text
                            idx = list(parent).index(elem)
                            for child in list(elem):
                                elem.remove(child)
                                parent.insert(idx, child)
                                idx += 1
                            parent.remove(elem)
                        else:
                            # Excel / standalone hyperlink: remove element entirely
                            parent.remove(elem)
                    elif (
                        tag_local in (
                            "externalData",
                            "hlinkClick",
                            "hlinkHover",
                            "hlinkMouseOver",
                            "oleObject",
                            "object",
                            "control",
                            "legacyDrawing",
                            "legacyDrawingHF",
                            "drawing",
                            "tablePart",
                            "externalReference",
                            "connection",
                            "customWorkbookView",
                            "webExtension",
                        )
                        and parent is not None
                    ):
                        # Remove container element entirely since attribute-less element is schema-invalid
                        parent.remove(elem)
                    else:
                        del elem.attrib[attr]

                    # Prune empty parent containers if all children were removed
                    if parent is not None and len(parent) == 0:
                        parent_tag_local = parent.tag.split("}")[-1] if "}" in parent.tag else parent.tag
                        if parent_tag_local in (
                            "hyperlinks",
                            "oleObjects",
                            "controls",
                            "tableParts",
                            "customWorkbookViews",
                            "externalReferences",
                            "connections",
                        ):
                            grandparent = parent_map.get(parent)
                            if grandparent is not None:
                                grandparent.remove(parent)
                    break

        if modified and source_part.startswith("xl/"):
            self.invalidate_calc_chain()

        if modified:
            self._package.write_xml(source_part, root)

    def invalidate_calc_chain(self) -> None:
        """
        Safely remove /xl/calcChain.xml and its references when Excel content is modified.
        calcChain.xml is a transient calculation cache; Excel regenerates it cleanly on open.
        """
        calc_chain_part = "xl/calcChain.xml"
        if calc_chain_part in self._package.entries:
            self._package.remove_entry(calc_chain_part)

        # Remove override from [Content_Types].xml if present
        if CONTENT_TYPES_PART in self._package.entries:
            try:
                ct_root = self._package.read_xml(CONTENT_TYPES_PART)
                removed_ct = False
                for override in list(ct_root.findall(f"{{{CONTENT_TYPES_NAMESPACE}}}Override")):
                    part_name = override.attrib.get("PartName", "")
                    if part_name in ("/xl/calcChain.xml", "xl/calcChain.xml"):
                        ct_root.remove(override)
                        removed_ct = True
                if removed_ct:
                    self._package.write_xml(CONTENT_TYPES_PART, ct_root)
            except Exception:
                pass

        # Remove relationship from xl/_rels/workbook.xml.rels if present
        wb_rels = "xl/_rels/workbook.xml.rels"
        if wb_rels in self._package.entries:
            try:
                rels_root = self._package.read_xml(wb_rels)
                removed_rel = False
                calc_chain_rel_type = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/calcChain"
                for rel in list(rels_root.findall(f"{{{RELATIONSHIPS_NAMESPACE}}}Relationship")):
                    if rel.attrib.get("Type") == calc_chain_rel_type or "calcChain" in rel.attrib.get("Target", ""):
                        rels_root.remove(rel)
                        removed_rel = True
                if removed_rel:
                    self._package.write_xml(wb_rels, rels_root)
            except Exception:
                pass


class ContentTypeEditor:
    """Edits [Content_Types].xml entries addressed by canonical content-type IDs."""

    def __init__(self, package: PackageEditor) -> None:
        self._package = package

    def remove(self, node_id: str) -> None:
        if CONTENT_TYPES_PART not in self._package.entries:
            return
        root = self._package.read_xml(CONTENT_TYPES_PART)
        tag, attribute, value = _content_type_address(node_id)
        element = next(
            (candidate for candidate in root.findall(f"{{{CONTENT_TYPES_NAMESPACE}}}{tag}")
             if candidate.attrib.get(attribute) == value),
            None,
        )
        if element is not None:
            root.remove(element)
            self._package.write_xml(CONTENT_TYPES_PART, root)

    def rewrite(self, operation: PlanOperation) -> None:
        metadata = operation.metadata_view
        content_type = metadata.get("content_type")
        if content_type is None:
            raise ReconstructionError("Content-type rewrite requires content_type operation metadata")
        root = self._package.read_xml(CONTENT_TYPES_PART)
        tag, attribute, value = _content_type_address(operation.target_node)
        element = next(
            (candidate for candidate in root.findall(f"{{{CONTENT_TYPES_NAMESPACE}}}{tag}")
             if candidate.attrib.get(attribute) == value),
            None,
        )
        if element is None:
            raise ReconstructionError(f"Content-type target is absent: {operation.target_node}")
        element.attrib["ContentType"] = content_type
        self._package.write_xml(CONTENT_TYPES_PART, root)


class PackageSerializer:
    """Atomically serializes an edited package in deterministic entry order."""

    @staticmethod
    def _micro_sanitize_xml(data: bytes) -> bytes:
        """Micro-sanitizes XML payloads by removing executable scripts and active attributes."""
        try:
            from lxml import etree
            parser = etree.XMLParser(recover=True, resolve_entities=False)
            root = etree.fromstring(data, parser=parser)
            
            modified = False
            # 1. Strip script tags
            for elem in root.xpath('//*[local-name()="script" or local-name()="event"]'):
                elem.getparent().remove(elem)
                modified = True
                
            # 2. Strip dangerous active attributes (e.g., onclick, onmouseover)
            for elem in root.iter():
                dangerous_attrs = [attr for attr in elem.attrib if attr.lower().startswith('on')]
                for attr in dangerous_attrs:
                    del elem.attrib[attr]
                    modified = True
                    
            # 3. Defang External URLs in Relationships
            for elem in root.xpath('//*[local-name()="Relationship"]'):
                if elem.get('TargetMode') == 'External':
                    target = elem.get('Target')
                    if target and target.lower().startswith('http'):
                        # Defang the URL to prevent exfiltration while preserving file structure
                        defanged = target.replace('http', 'hxxp').replace('.', '[.]')
                        elem.set('Target', defanged)
                        modified = True
                        
            # 4. Strip Equation Editor & Exploit OLE Objects (CVE-2017-11882 / CVE-2018-0802)
            equation_clsids = {
                "0002ce02-0000-0000-c000-000000000046",
                "0002ce03-0000-0000-c000-000000000046",
            }
            for elem in list(root.iter()):
                is_equation_exploit = False
                for attr_name, attr_val in list(elem.attrib.items()):
                    val_lower = str(attr_val).lower()
                    name_lower = attr_name.lower()
                    if "progid" in name_lower and ("equation" in val_lower or "msdraw" in val_lower):
                        is_equation_exploit = True
                        break
                    if any(clsid in val_lower for clsid in equation_clsids):
                        is_equation_exploit = True
                        break
                if is_equation_exploit:
                    parent = elem.getparent()
                    if parent is not None:
                        parent.remove(elem)
                        modified = True
                        if len(parent) == 0:
                            grandparent = parent.getparent()
                            if grandparent is not None:
                                grandparent.remove(parent)

            res = etree.tostring(root, xml_declaration=True, encoding='utf-8') if modified else data
            for marker in (b"Equation.3", b"Equation.2", b"Equation.DSMT4", b"0002CE02-0000-0000-C000-000000000046", b"0002ce02-0000-0000-c000-000000000046"):
                if marker in res:
                    res = res.replace(marker, b"Defanged.Disabled")
            return res
        except Exception:
            # FAIL-CLOSED: If the file claims to be XML but is so malformed it crashes the parser,
            # it is highly likely a binary exploit attempting to evade detection. Neutralize it entirely.
            return b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><FailClosedError>MALFORMED_XML_NEUTRALIZED_BY_CDR</FailClosedError>"
        return data

    @staticmethod
    def write(package: PackageEditor, output_path: Path) -> None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        temporary_name = ""
        
        # TOPOLOGICAL AWARENESS: Discover all OLE Objects via relationship mapping
        # instead of relying on standard Microsoft folder structures.
        ole_targets = set()
        try:
            from lxml import etree
            parser = etree.XMLParser(recover=True, resolve_entities=False)
            import os
            for name, entry in package.entries.items():
                if name.endswith('.rels'):
                    try:
                        root = etree.fromstring(entry.data, parser=parser)
                        for rel in root.xpath('//*[local-name()="Relationship"]'):
                            if 'oleObject' in str(rel.get('Type', '')):
                                target = rel.get('Target')
                                if target and not target.startswith('http'):
                                    import urllib.parse
                                    parsed = urllib.parse.urlparse(target)
                                    clean_target = urllib.parse.unquote(parsed.path)
                                    ole_targets.add(os.path.basename(clean_target))
                    except Exception:
                        pass
        except Exception:
            pass

        try:
            with NamedTemporaryFile(delete=False, dir=output_path.parent, suffix=".zip") as temporary:
                temporary_name = temporary.name
            with zipfile.ZipFile(temporary_name, "w") as archive:
                for name in sorted(package.entries):
                    entry = package.entries[name]
                    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                    info.compress_type = entry.compression
                    info.external_attr = entry.external_attr
                    
                    # Apply Micro-Sanitization to XML/VML payloads!
                    payload_data = entry.data
                    if name.endswith('.xml') or name.endswith('.rels') or name.endswith('.vml'):
                        payload_data = PackageSerializer._micro_sanitize_xml(payload_data)
                        
                    # Apply Binary Defanging to OLE Objects (Topologically mapped, folder AND extension agnostic!)
                    import os
                    if os.path.basename(name) in ole_targets:
                        # Neutralize the compiled binary by overwriting it with a safe defanged payload
                        payload_data = b"DEFANGED_BY_CDR_BINARY_NEUTRALIZATION"
                        
                    archive.writestr(info, payload_data)
            os.replace(temporary_name, output_path)
        except (OSError, zipfile.BadZipFile) as error:
            if temporary_name:
                Path(temporary_name).unlink(missing_ok=True)
            raise ReconstructionError(f"Cannot write reconstructed package {output_path}: {error}") from error


class Writer:
    """Policy-blind coordinator that applies an ExecutionPlan to an OOXML ZIP package."""

    def write(self, input_package: Path, execution_plan: ExecutionPlan, output_package: Path) -> None:
        """Apply *execution_plan* and atomically produce *output_package*."""
        package = PackageEditor.load(Path(input_package))
        for operation in execution_plan:
            self._apply(package, operation)
        package.flush()
        PackageSerializer.write(package, Path(output_package))

    def _apply(self, package: PackageEditor, operation: PlanOperation) -> None:
        if operation.operation is OperationType.REMOVE_NODE:
            self._remove_node(package, operation)
        elif operation.operation is OperationType.REMOVE_EDGE:
            self._remove_edge(package, operation)
        elif operation.operation is OperationType.DISCONNECT_RELATIONSHIP:
            package.relationships.remove_relationship(operation.target_node)
        elif operation.operation is OperationType.REWRITE_METADATA:
            package.content_types.rewrite(operation)
        elif operation.operation is OperationType.PRESERVE_NODE:
            return
        else:
            raise ReconstructionError(f"Unsupported semantic operation: {operation.operation.value}")

    @staticmethod
    def _remove_node(package: PackageEditor, operation: PlanOperation) -> None:
        node_id = operation.target_node
        if node_id.startswith("PART::"):
            package.parts.remove(node_id)
            if "xl/" in node_id:
                package.relationships.invalidate_calc_chain()
        elif node_id.startswith("RELS::"):
            package.relationships.remove_part(node_id)
        elif node_id.startswith("REL::"):
            package.relationships.remove_relationship(node_id)
        elif node_id.startswith("CT::"):
            package.content_types.remove(node_id)
        elif node_id.startswith("INLINE::"):
            package.relationships.remove_inline_reference(operation)
        else:
            raise ReconstructionError(f"Unsupported node-removal target: {node_id}")

    @staticmethod
    def _remove_edge(package: PackageEditor, operation: PlanOperation) -> None:
        assert operation.edge is not None
        edge = operation.edge
        if edge.edge_type is EdgeType.RELATIONSHIP:
            package.relationships.remove_relationship(edge.from_node)
        elif edge.edge_type is EdgeType.INLINE_REFERENCE:
            package.relationships.remove_inline_reference(operation)
        elif edge.edge_type is EdgeType.CONTENT_TYPE:
            package.content_types.remove(edge.to_node)
        else:
            raise ReconstructionError(f"Unsupported edge removal: {edge.edge_type.name}")


def _part_name(node_id: str) -> str:
    if not node_id.startswith("PART::"):
        raise ReconstructionError(f"Expected PackagePart node ID: {node_id}")
    return node_id[len("PART::"):]


def _relationship_part_name(node_id: str) -> str:
    if not node_id.startswith("RELS::"):
        raise ReconstructionError(f"Expected RelationshipPart node ID: {node_id}")
    return node_id[len("RELS::"):]


def _relationship_address(node_id: str) -> Tuple[str, str]:
    if not node_id.startswith("REL::"):
        raise ReconstructionError(f"Expected Relationship node ID: {node_id}")
    try:
        return node_id[len("REL::"):].rsplit("::", 1)
    except ValueError as error:
        raise ReconstructionError(f"Malformed Relationship node ID: {node_id}") from error


def _content_type_address(node_id: str) -> Tuple[str, str, str]:
    if node_id.startswith("CT::DEFAULT::"):
        return "Default", "Extension", node_id[len("CT::DEFAULT::"):]
    if node_id.startswith("CT::"):
        return "Override", "PartName", node_id[len("CT::"):]
    raise ReconstructionError(f"Expected ContentType node ID: {node_id}")
