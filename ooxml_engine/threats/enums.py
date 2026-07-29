from enum import Enum

class GraphNodeType(Enum):
    """Semantic node kinds that a threat rule may evaluate."""

    PACKAGE_PART = "package_part"
    RELATIONSHIP = "relationship"
    CONTENT_TYPE = "content_type"
    INLINE_REFERENCE = "inline_reference"
    RELATIONSHIP_PART = "relationship_part"
    PACKAGE_ROOT = "package_root"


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

