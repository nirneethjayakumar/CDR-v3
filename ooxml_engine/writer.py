"""Deterministic execution of immutable OOXML reconstruction plans."""

from dataclasses import dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Dict, Tuple
import os
import zipfile
import xml.etree.ElementTree as ET

from .entities import EdgeType
from .exceptions import ReconstructionError
from .transformation.execution_plan import ExecutionPlan, OperationType, PlanOperation


CONTENT_TYPES_PART = "[Content_Types].xml"
CONTENT_TYPES_NAMESPACE = "http://schemas.openxmlformats.org/package/2006/content-types"
RELATIONSHIPS_NAMESPACE = "http://schemas.openxmlformats.org/package/2006/relationships"
OFFICE_RELATIONSHIPS_NAMESPACE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"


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

    @classmethod
    def load(cls, package_path: Path) -> "PackageEditor":
        try:
            with zipfile.ZipFile(package_path, "r") as archive:
                entries = {
                    info.filename: _PackageEntry(
                        archive.read(info.filename), info.compress_type, info.external_attr
                    )
                    for info in archive.infolist()
                    if not info.is_dir()
                }
        except (OSError, zipfile.BadZipFile) as error:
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

    def read_xml(self, name: str) -> ET.Element:
        entry = self.require_entry(name)
        try:
            return ET.fromstring(entry.data)
        except ET.ParseError as error:
            raise ReconstructionError(f"Cannot edit malformed XML package part: {name}") from error

    def write_xml(self, name: str, root: ET.Element) -> None:
        entry = self.require_entry(name)
        entry.data = ET.tostring(root, encoding="utf-8", xml_declaration=True)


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
        root = self._package.read_xml(rels_name)
        relationship = next(
            (element for element in root.findall(f"{{{RELATIONSHIPS_NAMESPACE}}}Relationship")
             if element.attrib.get("Id") == relationship_id),
            None,
        )
        if relationship is None:
            raise ReconstructionError(f"Relationship target is absent from {rels_name}: {relationship_id}")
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
        root = self._package.read_xml(source_part)
        matching_attributes = [
            (element, attribute)
            for element in root.iter()
            for attribute, value in element.attrib.items()
            if attribute.startswith(f"{{{OFFICE_RELATIONSHIPS_NAMESPACE}}}") and value == relationship_id
        ]
        if len(matching_attributes) != 1:
            raise ReconstructionError(
                f"Inline-reference removal is ambiguous in {source_part}: {relationship_id}"
            )
        element, attribute = matching_attributes[0]
        del element.attrib[attribute]
        self._package.write_xml(source_part, root)


class ContentTypeEditor:
    """Edits [Content_Types].xml entries addressed by canonical content-type IDs."""

    def __init__(self, package: PackageEditor) -> None:
        self._package = package

    def remove(self, node_id: str) -> None:
        root = self._package.read_xml(CONTENT_TYPES_PART)
        tag, attribute, value = _content_type_address(node_id)
        element = next(
            (candidate for candidate in root.findall(f"{{{CONTENT_TYPES_NAMESPACE}}}{tag}")
             if candidate.attrib.get(attribute) == value),
            None,
        )
        if element is None:
            raise ReconstructionError(f"Content-type target is absent: {node_id}")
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
    def write(package: PackageEditor, output_path: Path) -> None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        temporary_name = ""
        try:
            with NamedTemporaryFile(delete=False, dir=output_path.parent, suffix=".zip") as temporary:
                temporary_name = temporary.name
            with zipfile.ZipFile(temporary_name, "w") as archive:
                for name in sorted(package.entries):
                    entry = package.entries[name]
                    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                    info.compress_type = entry.compression
                    info.external_attr = entry.external_attr
                    archive.writestr(info, entry.data)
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
