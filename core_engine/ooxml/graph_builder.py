import zipfile
import xml.etree.ElementTree as ET
from pathlib import PurePosixPath
from typing import Dict, Set, Tuple
from core_engine.core.entities import (
    PackageGraph,
    PackagePart,
    RelationshipPart,
    Relationship,
    ContentType,
    InlineReference,
    NodeId,
    EdgeType,
    TargetMode,
    ContentTypeKind,
)
from xml.etree.ElementTree import ParseError
from core_engine.core.threats.identifiers import OoxmlIdentifiers
from core_engine.ooxml.mce_processor import MCEProcessor



class BuilderException(Exception):
    """Custom exception for Builder errors."""
    pass


class NodeIdGenerator:
    """Central source of unique identities for nodes created by the builder."""
    def __init__(self):
        self._issued: Set[str] = set()
        self._inline_counts: Dict[str, int] = {}

    def relationship(self, rels_name: str, relationship_id: str) -> str:
        return self._issue(NodeId.relationship(rels_name, relationship_id))

    def inline_reference(self, source_part: str) -> str:
        count = self._inline_counts.get(source_part, 0) + 1
        self._inline_counts[source_part] = count
        return self._issue(NodeId.inline_reference(source_part, count))

    def _issue(self, node_id: str) -> str:
        if node_id in self._issued:
            raise BuilderException(f"Duplicate node identity: {node_id}")
        self._issued.add(node_id)
        return node_id


class Builder:
    """
    The Builder parses an OOXML package and constructs a fully connected PackageGraph.
    """
    def __init__(self):
        self.graph = PackageGraph()
        self._node_ids = NodeIdGenerator()
        self._relationship_lookup: Dict[Tuple[str, str], str] = {}
        self._mce_processor = MCEProcessor()

    def build(self, package_path: str) -> PackageGraph:
        self.graph = PackageGraph()
        self._node_ids = NodeIdGenerator()
        self._relationship_lookup = {}
        try:
            from security import inspect_zip_archive, ZipSecurityError
            inspect_zip_archive(package_path)
            with zipfile.ZipFile(package_path, "r") as z:
                self._enumerate_zip_members(z)
                self._parse_content_types(z)
                self._parse_relationships(z)
                self._parse_xml_parts(z)
        except Exception as err:
            raise BuilderException(f"Package validation failure for '{package_path}': {err}") from err
        
        return self.graph
    def _enumerate_zip_members(self, z: zipfile.ZipFile):
        """
        Enumerate every ZIP member and create PackagePart objects.
        Filters out relationship parts (.rels), content types ([Content_Types].xml),
        and directory entry headers (ending with / or marked as directories).
        """
        for info in z.infolist():
            if info.is_dir() or info.filename.endswith("/") or info.filename.endswith("\\"):
                continue
            file = info.filename
            if not file.endswith(".rels") and file != "[Content_Types].xml":
                if NodeId.part(file) in self.graph.parts:
                    raise BuilderException(f"Duplicate PackagePart found: {file}")
                self.graph.add_part(PackagePart(name=file))

    def _parse_content_types(self, z: zipfile.ZipFile):
        """
        Parse [Content_Types].xml and create ContentType objects.
        """
        content_types_path = "[Content_Types].xml"
        if content_types_path not in z.namelist():
            raise BuilderException("Missing [Content_Types].xml in the package.")

        with z.open(content_types_path) as f:
            try:
                from security import safe_parse_xml
                root = safe_parse_xml(f.read())
            except Exception as exc:
                raise BuilderException(f"Malformed or unsafe [Content_Types].xml: {exc}")

            # Parse Default content types
            for default in root.findall("{http://schemas.openxmlformats.org/package/2006/content-types}Default"):
                extension = default.attrib.get("Extension")
                content_type = default.attrib.get("ContentType")
                if extension and content_type:
                    node_id = NodeId.default_content_type(extension)
                    if node_id in self.graph.content_types:
                        raise BuilderException(f"Duplicate Default content type for extension: {extension}")
                    self.graph.add_content_type(
                        ContentType(part_name=None, content_type=content_type, kind=ContentTypeKind.DEFAULT, extension=extension)
                    )

            # Parse Override content types
            for override in root.findall("{http://schemas.openxmlformats.org/package/2006/content-types}Override"):
                part_name = override.attrib.get("PartName")
                content_type = override.attrib.get("ContentType")
                if part_name and content_type:
                    cleaned_part = part_name.lstrip('/')
                    if cleaned_part.endswith(".rels"):
                        continue
                    node_id = NodeId.content_type(part_name)
                    if node_id in self.graph.content_types:
                        raise BuilderException(f"Duplicate Override content type for part: {part_name}")
                    self.graph.add_content_type(
                        ContentType(part_name=part_name, content_type=content_type, kind=ContentTypeKind.OVERRIDE)
                    )
                    # Connect PackagePart to ContentType
                    part_id = NodeId.part(cleaned_part)
                    if part_id in self.graph.parts:
                        self.graph.add_edge(part_id, node_id, EdgeType.CONTENT_TYPE)

    def _parse_relationships(self, z: zipfile.ZipFile):
        """
        Parse all .rels files and create RelationshipPart and Relationship objects.
        """
        from security import safe_parse_xml
        for file in z.namelist():
            if file == "_rels/.rels":
                continue
            if file.endswith(".rels"):
                owning_part = self._get_owning_part(file)
                rel_part_id = NodeId.relationship_part(file)
                if rel_part_id in self.graph.relationship_parts:
                    raise BuilderException(f"Duplicate RelationshipPart found: {file}")
                
                # Flag for divergent representation attacks (malformed path separator)
                is_file_malformed = "\\" in file
                
                self.graph.add_relationship_part(RelationshipPart(
                    name=file, 
                    owning_part=owning_part,
                    is_malformed_path=is_file_malformed
                ))
                self.graph.add_edge(NodeId.part(owning_part), rel_part_id, EdgeType.STRUCTURAL)

                with z.open(file) as f:
                    try:
                        root = safe_parse_xml(f.read())
                    except Exception as exc:
                        raise BuilderException(f"Malformed or unsafe .rels file '{file}': {exc}")

                    for rel in root.findall("{http://schemas.openxmlformats.org/package/2006/relationships}Relationship"):
                        rel_id = rel.attrib.get("Id")
                        rel_type = OoxmlIdentifiers.normalize_relationship_type(rel.attrib["Type"])
                        target = rel.attrib.get("Target")
                        target_mode = rel.attrib.get("TargetMode","Internal")

                        if rel_id and rel_type and target:
                            # Create globally unique relationship ID
                            relationship_id = self._node_ids.relationship(file, rel_id)
                            if relationship_id in self.graph.relationships:
                                raise BuilderException(f"Duplicate Relationship ID found: {relationship_id}")
                            resolved_part = (
                                self._resolve_existing_part(owning_part, target)
                                if target_mode == "Internal" else None
                            )
                            is_target_malformed = "\\" in target
                            relationship = Relationship(
                                id=relationship_id,
                                relationship_type=rel_type,
                                target_uri=target,
                                resolved_part=resolved_part,
                                target_mode=TargetMode.EXTERNAL if target_mode == "External" else TargetMode.INTERNAL,
                                is_malformed_path=is_file_malformed or is_target_malformed
                            )
                            self.graph.add_relationship(relationship)
                            self._relationship_lookup[(owning_part, rel_id)] = relationship_id
                            self.graph.add_edge(rel_part_id, relationship_id, EdgeType.STRUCTURAL)

                            if resolved_part:
                                self.graph.add_edge(relationship_id, NodeId.part(resolved_part), EdgeType.RELATIONSHIP)

        self._parse_package_root_relationships(z)

    def _parse_package_root_relationships(self, z: zipfile.ZipFile):
        """Parse the OPC package root; _rels/.rels is not a RelationshipPart."""
        from security import safe_parse_xml
        root_rels = "_rels/.rels"
        if root_rels not in z.namelist():
            raise BuilderException("Missing package root _rels/.rels.")
        
        with z.open(root_rels) as f:
            try:
                root = safe_parse_xml(f.read())
            except Exception as exc:
                raise BuilderException(f"Malformed or unsafe package root _rels/.rels: {exc}")

        namespace = "{http://schemas.openxmlformats.org/package/2006/relationships}"
        for rel in root.findall(f"{namespace}Relationship"):
            rel_id = rel.attrib.get("Id")
            rel_type = OoxmlIdentifiers.normalize_relationship_type(rel.attrib.get("Type"))
            target = rel.attrib.get("Target")
            if not (rel_id and rel_type and target):
                continue
            mode = rel.attrib.get("TargetMode", "Internal")
            relationship_id = self._node_ids.relationship(root_rels, rel_id)
            resolved_part = self._resolve_existing_part("/", target) if mode == "Internal" else None
            self.graph.add_relationship(Relationship(
                id=relationship_id, relationship_type=rel_type, target_uri=target,
                resolved_part=resolved_part,
                target_mode=TargetMode.EXTERNAL if mode == "External" else TargetMode.INTERNAL,
            ))
            self._relationship_lookup[(NodeId.PACKAGE_ROOT, rel_id)] = relationship_id
            self.graph.add_edge(self.graph.package_root_node, relationship_id, EdgeType.STRUCTURAL)

            if resolved_part:
                self.graph.add_edge(relationship_id, NodeId.part(resolved_part), EdgeType.RELATIONSHIP)
            if (rel_type == OoxmlIdentifiers.RELATIONSHIP_OFFICE_DOCUMENT and resolved_part):
                self.graph.package_roots.append(NodeId.part(resolved_part))


    def _parse_xml_parts(self, z: zipfile.ZipFile):
        """
        Parse all XML parts and discover InlineReference objects in O(N) linear time.
        """
        from security import safe_parse_xml
        rel_attr_prefix = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"

        for info in z.infolist():
            if info.is_dir() or info.filename.endswith("/") or info.filename.endswith("\\"):
                continue
            file = info.filename
            if file.endswith(".xml") and not file.endswith(".rels") and file != "[Content_Types].xml":
                with z.open(file) as f:
                    raw_data = f.read()

                # Fast pre-check: skip massive data parts (e.g. sharedStrings.xml) if they have no relationship attributes or MCE
                if (
                    b"http://schemas.openxmlformats.org/officeDocument/2006/relationships" not in raw_data
                    and b":id=" not in raw_data
                    and b":embed=" not in raw_data
                    and b":href=" not in raw_data
                    and b"AlternateContent" not in raw_data
                ):
                    continue

                try:
                    root = safe_parse_xml(raw_data)
                except Exception as exc:
                    raise BuilderException(f"Malformed or unsafe XML file '{file}': {exc}")

                # Apply MCE branch evaluation and tag restructuring
                root = self._mce_processor.evaluate_and_restructure(root, raw_data)

                # Linear-time single pass: build parent map and positional indices in O(N)
                parent_map: dict[ET.Element, ET.Element] = {}
                index_map: dict[ET.Element, int] = {root: 1}

                stack = [root]
                while stack:
                    curr = stack.pop()
                    tag_counts: dict[str, int] = {}
                    for child in curr:
                        parent_map[child] = curr
                        c_idx = tag_counts.get(child.tag, 0) + 1
                        tag_counts[child.tag] = c_idx
                        index_map[child] = c_idx
                        stack.append(child)

                for elem in root.iter():
                    for attr, relationship_id in elem.attrib.items():
                        if attr.startswith(rel_attr_prefix):
                            container_element = self._get_xml_path(elem, parent_map, index_map)
                            inline_ref = InlineReference(
                                id=self._node_ids.inline_reference(file),
                                source_part=file,
                                relationship_id=relationship_id,
                                container_element=container_element,
                            )
                            self.graph.add_inline_reference(inline_ref)

                            full_relationship_id = self._relationship_lookup.get((file, relationship_id))
                            if full_relationship_id is None:
                                raise BuilderException(
                                    f"Inline reference in {file} does not resolve to a relationship: "
                                    f"{relationship_id}"
                                )

                            # Add edges for InlineReference
                            self.graph.add_edge(NodeId.part(file), inline_ref.id, EdgeType.STRUCTURAL)
                            self.graph.add_edge(inline_ref.id, full_relationship_id, EdgeType.INLINE_REFERENCE)

    def _get_owning_part(self, rels_path: str) -> str:
        """
        Derive the owning part of a .rels file.
        """
        # Normalize backslashes to handle divergent representation attacks
        normalized_path = rels_path.replace("\\", "/")
        path = PurePosixPath(normalized_path)
        if path.parent.name == "_rels":
            return str(path.parent.parent / path.stem)
        raise BuilderException(f"Invalid .rels path: {rels_path}")

    def _resolve_target(self, base_part: str, target: str) -> str:
        """
        Resolve a target URI into a PackagePart name using OPC URI normalization.
        """
        base_path = PurePosixPath(base_part).parent
        normalized_path = str(base_path / target).replace("\\", "/")
        segments = []
        for segment in normalized_path.split("/"):
            if not segment or segment == ".":
                continue
            if segment == "..":
                if segments:
                    segments.pop()
            else:
                segments.append(segment)
        return "/".join(segments)

    def _resolve_existing_part(self, base_part: str, target: str) -> str | None:
        """Resolve an internal target only when the target part exists in the graph."""
        resolved_part = self._resolve_target(base_part, target)
        return resolved_part if NodeId.part(resolved_part) in self.graph.parts else None

    def _get_xml_path(self, element: ET.Element, parent_map: dict, index_map: dict | None = None) -> str:
        """Return the reference element's expanded, positional XML path in O(depth) time."""
        nodes = []
        curr = element
        while curr is not None:
            idx = index_map.get(curr, 1) if index_map is not None else 1
            nodes.append(f"{curr.tag}[{idx}]")
            curr = parent_map.get(curr)
        return "/" + "/".join(reversed(nodes))
