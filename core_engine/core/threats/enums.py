from enum import Enum

class GraphNodeType(Enum):
    """Semantic node kinds that a threat rule may evaluate."""

    PACKAGE_PART = "package_part"
    RELATIONSHIP = "relationship"
    CONTENT_TYPE = "content_type"
    INLINE_REFERENCE = "inline_reference"
    RELATIONSHIP_PART = "relationship_part"
    PACKAGE_ROOT = "package_root"
    
    # PDF specific nodes
    PDF_ROOT = "pdf_root"
    PDF_DICTIONARY = "pdf_dictionary"
    PDF_STREAM = "pdf_stream"
    PDF_ACROFORM = "pdf_acroform"
    PDF_ANNOTATION = "pdf_annotation"
    PDF_ACTION = "pdf_action"
    PDF_JAVASCRIPT = "pdf_javascript"
    PDF_MALFORMED_STREAM = "pdf_malformed_stream"
    PDF_UNKNOWN_STREAM = "pdf_unknown_stream"
    PDF_MASQUERADING_EXECUTABLE = "pdf_masquerading_executable"
    PDF_FONT_EXPLOIT = "pdf_font_exploit"


class ThreatCategory(Enum):
    MACRO = "macro"
    ACTIVEX = "activex"
    EMBEDDED_OBJECT = "embedded_object"
    EMBEDDED_PACKAGE = "embedded_package"
    EXTERNAL_REFERENCE = "external_reference"
    DDE = "dde"
    BINARY = "binary"
    EXTERNAL_TEMPLATE = "external_template"
    SECURITY_METADATA = "security_metadata"
    JAVASCRIPT = "javascript"
    INTERACTIVE_ACTION = "interactive_action"
    MALFORMED_CONTENT = "malformed_content"


class ConditionOperator(Enum):
    EQUALS = "equals"
    CONTAINS = "contains"
    MATCHES_REGEX = "matches_regex"


class ThreatSeverity(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

__all__ = [
    "GraphNodeType",
    "ThreatCategory",
    "ConditionOperator",
    "ThreatSeverity",
]
