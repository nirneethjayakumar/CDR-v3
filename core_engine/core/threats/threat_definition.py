"""
core_engine.core.threats.threat_definition
=======================================

Domain model describing *what* constitutes a threat within the OOXML
Content Disarm and Reconstruction (CDR) engine.

Architectural responsibility
-----------------------------
This module is the single source of truth for the *shape* of a threat
definition. It contains only immutable, declarative domain objects. It
does not know how to load definitions (that is the responsibility of a
future ``threat_loader.py``), how to evaluate them against a
``PackageGraph`` (that is the responsibility of ``DeclarativeThreatMatcher``
in ``threat_matchers.py``), and it performs no graph traversal, no file
I/O, and no validation against external data sources.

A ``ThreatDefinition`` is a pure description: identity, classification,
applicability, and a set of ``ThreatCondition`` predicates that a
matcher will later interpret and evaluate. This module deliberately
says nothing about *how* a condition or operator is evaluated -- only
what shape a condition takes. In particular, the domain model does not
validate or constrain operator names; that validation belongs to
whichever component loads and interprets definitions (e.g. a future
``threat_loader.py``), not to this module.

Design notes
------------
* Every class here is a frozen ``dataclass``: instances are immutable
  value objects, safe to share, hash, and cache.
* Tuples and ``FrozenSet`` are used in place of lists/dicts/sets so
  that every domain object remains hashable and cannot be mutated by
  callers after construction.
* No dictionaries are used to represent structured domain concepts.
* The model intentionally uses exactly two classes: ``ThreatCondition``
  for a single predicate and ``ThreatDefinition`` as the aggregate
  root. No intermediate wrapper classes are introduced for concepts
  that are never reused independently (e.g. metadata, applicability
  scope, or operator identity) -- flattening those onto the aggregate
  keeps the model simple without sacrificing JSON-loadability, since a
  future loader can populate flat fields directly from a flat JSON
  object.
* No inheritance is introduced. The two classes model distinct,
  non-overlapping concepts (a single predicate vs. the full aggregate),
  so subclassing would add coupling without improving the design.
* ``conditions`` on ``ThreatDefinition`` are combined with logical AND:
  a definition is matched only when every condition holds. This is a
  fixed domain semantic, not a matcher-configurable behavior, because
  every current threat definition is conjunctive. Should a genuine need
  for disjunction (OR) arise, it should be introduced explicitly at
  that point rather than left as an undefined or implicit possibility
  today.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import FrozenSet, Tuple, Union

from .enums import (
    ConditionOperator,
    GraphNodeType,
    ThreatCategory,
    ThreatSeverity,
)

__all__ = [
    "ConditionValue",
    "ThreatCondition",
    "ThreatDefinition",
]

ConditionValue = Union[str, int, float, bool]

# ---------------------------------------------------------------------------
# Threat Condition
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ThreatCondition:
    """
    Represents a single condition that must be satisfied for a threat.

    Example:
        field = "relationship_type"
        operator = "equals"
        value = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/control"
    """

    field: str
    operator: ConditionOperator
    value: ConditionValue


@dataclass(frozen=True)
class ThreatDefinition:

    id: str
    name: str
    description: str
    category: ThreatCategory
    severity: ThreatSeverity
    node_types: FrozenSet[GraphNodeType]
    conditions: Tuple[ThreatCondition, ...]
    enabled: bool = True

    def __post_init__(self) -> None:
        if len(self.conditions) == 0:
            raise ValueError(
                "ThreatDefinition requires at least one ThreatCondition."
            )