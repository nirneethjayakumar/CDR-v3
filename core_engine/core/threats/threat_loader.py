"""
core_engine.core.threats.threat_loader
===================================

Persistence component responsible for loading declarative threat
definitions from one or more JSON threat-database files and converting
them into immutable :class:`~core_engine.core.threats.threat_definition.ThreatDefinition`
objects.

Architectural responsibility
-----------------------------
``ThreatLoader`` is a persistence component only. It reads JSON files
conforming to the project's threat-database schema, validates their
structure exhaustively, and constructs the immutable domain objects
defined in ``threat_definition.py``. It performs no threat matching, no
graph traversal, no dependency analysis, no sanitization, no execution
planning, and no reconstruction. It does not import, reference, or
depend on ``PackageGraph``, ``ThreatMatcher``, ``Engine``,
``ExecutionPlan``, ``Writer``, or any other reconstruction-related
module. Its sole responsibility is transforming persistent JSON data
into immutable domain objects that other, independent components may
later consume.

Design notes
------------
* The loader is deterministic, side-effect free, and read-only. It
  never mutates the JSON data it reads, never mutates the domain
  objects it constructs, and never mutates any external state.
* The public :meth:`ThreatLoader.load` method accepts any number of
  database file paths and returns a single, merged, immutable
  ``Tuple[ThreatDefinition, ...]``. Supporting additional databases in
  the future requires no changes to this module -- callers simply pass
  more paths.
* Every failure mode -- a missing file, malformed JSON, a missing or
  mistyped field, an invalid enum value, an empty required collection,
  or a duplicate identifier -- is reported through a single exception
  type, :class:`ThreatLoaderError`, with a message precise enough to
  locate the offending file, definition, and (where applicable)
  condition index without inspecting a stack trace. Underlying
  exceptions (``OSError``, ``json.JSONDecodeError``, ``KeyError``,
  ``TypeError``, ``ValueError``) are never allowed to propagate to
  callers; they are always wrapped, with the original exception
  preserved as the cause via ``raise ... from ...``.
* Threat definitions marked ``"enabled": false`` are parsed and
  validated (so malformed disabled definitions are still caught early)
  but are silently excluded from the returned collection.
* Duplicate identifiers are rejected across *all* loaded databases,
  regardless of a definition's enabled state, since the identifier
  namespace itself must remain unique independent of whether a given
  definition is currently active.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple, Union

from .enums import ConditionOperator, GraphNodeType, ThreatCategory, ThreatSeverity
from .threat_definition import ConditionValue, ThreatCondition, ThreatDefinition

__all__ = [
    "ThreatLoaderError",
    "DatabasePath",
    "ThreatLoader",
]

#: A database file path, as accepted by :meth:`ThreatLoader.load`.
DatabasePath = Union[str, Path]

#: The set of primitive JSON value types accepted as a condition value.
_VALID_CONDITION_VALUE_TYPES = (str, int, float, bool)

#: The keys required to be present on every threat-database document.
_REQUIRED_DATABASE_KEYS = ("schema_version", "definitions")

#: The keys required to be present on every threat-definition entry.
#: "enabled" is intentionally excluded: it is optional and defaults to
#: ``True`` when omitted, matching the default on the ThreatDefinition
#: dataclass itself.
_REQUIRED_DEFINITION_KEYS = (
    "id",
    "name",
    "description",
    "category",
    "severity",
    "node_types",
    "conditions",
)

#: The keys required to be present on every threat-condition entry.
_REQUIRED_CONDITION_KEYS = ("field", "operator", "value")

#: Schema versions this loader can safely parse. A database file whose
#: ``schema_version`` is not listed here is rejected outright, forcing
#: an explicit loader update whenever the schema evolves.
_SUPPORTED_SCHEMA_VERSIONS = frozenset({"1.0.0", "1.0"})


class ThreatLoaderError(Exception):
    """
    Raised for any failure encountered while loading or validating a
    threat database.

    This is the exclusive exception type raised by :class:`ThreatLoader`.
    Raw exceptions originating from file I/O, JSON parsing, missing
    keys, incorrect types, or invalid enum values are always caught
    internally and re-raised as a ``ThreatLoaderError`` with a
    context-rich message, preserving the original exception as the
    cause.
    """


class ThreatLoader:
    """
    Loads immutable :class:`ThreatDefinition` objects from one or more
    JSON threat-database files.

    ``ThreatLoader`` has a single public entry point, :meth:`load`,
    which accepts any number of database file paths, validates each
    one independently, and returns a single merged, immutable
    collection of every *enabled* threat definition found across all
    of them. Definitions marked disabled are validated but excluded
    from the result. Identifiers must be unique across all supplied
    databases; a duplicate identifier -- enabled or disabled, in the
    same file or a different one -- is a loading error.

    Instances of this class hold no state between calls to
    :meth:`load`; each invocation is independent and side-effect free.
    """

    def load(self, database_paths: Iterable[DatabasePath]) -> Tuple[ThreatDefinition, ...]:
        """
        Load and merge threat definitions from the given database files.

        Parameters
        ----------
        database_paths:
            An iterable of one or more paths to JSON threat-database
            files, each conforming to the project's threat-database
            schema (a document with a ``schema_version`` string and a
            ``definitions`` array).

        Returns
        -------
        Tuple[ThreatDefinition, ...]
            Every enabled threat definition found across all supplied
            databases, merged into a single immutable tuple. Disabled
            definitions are excluded.

        Raises
        ------
        ThreatLoaderError
            If any database file is missing, unreadable, malformed, or
            fails structural or semantic validation, or if a duplicate
            threat identifier is found across the supplied databases.
        """
        paths = [Path(path) for path in database_paths]
        if not paths:
            raise ThreatLoaderError(
                "ThreatLoader.load() requires at least one database path; "
                "none were provided."
            )

        seen_ids: Dict[str, Path] = {}
        merged_definitions: List[ThreatDefinition] = []

        for path in paths:
            database_document = self._read_json_file(path)
            self._validate_database_structure(database_document, path)
            definitions = self._parse_database_definitions(
                database_document, path, seen_ids
            )
            merged_definitions.extend(definitions)

        return tuple(merged_definitions)

    # ------------------------------------------------------------------
    # File I/O and top-level JSON parsing
    # ------------------------------------------------------------------

    def _read_json_file(self, path: Path) -> Any:
        """
        Read and JSON-decode the file at ``path``.

        Raises
        ------
        ThreatLoaderError
            If the file cannot be read from disk or does not contain
            valid JSON.
        """
        try:
            raw_text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ThreatLoaderError(
                f"Unable to read threat database file '{path}': {exc}"
            ) from exc

        try:
            return json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise ThreatLoaderError(
                f"Threat database file '{path}' does not contain valid JSON "
                f"(line {exc.lineno}, column {exc.colno}): {exc.msg}"
            ) from exc

    # ------------------------------------------------------------------
    # Database-level structural validation
    # ------------------------------------------------------------------

    def _validate_database_structure(self, document: Any, path: Path) -> None:
        """
        Validate that ``document`` has the shape of a threat-database
        document before any further parsing occurs.

        Raises
        ------
        ThreatLoaderError
            If ``document`` is not an object, is missing a required
            top-level key, or has a top-level key of the wrong type.
        """
        if not isinstance(document, dict):
            raise ThreatLoaderError(
                f"Threat database file '{path}' must contain a JSON object "
                f"at the root; found {self._type_name(document)}."
            )

        for key in _REQUIRED_DATABASE_KEYS:
            if key not in document:
                raise ThreatLoaderError(
                    f"Threat database file '{path}' is missing the required "
                    f"top-level key '{key}'."
                )

        if not isinstance(document["schema_version"], str) or not document[
            "schema_version"
        ].strip():
            raise ThreatLoaderError(
                f"Threat database file '{path}' has an invalid "
                f"'schema_version': expected a non-empty string, found "
                f"{self._type_name(document['schema_version'])}."
            )

        version = document["schema_version"].strip()
        if version not in _SUPPORTED_SCHEMA_VERSIONS:
            raise ThreatLoaderError(
                f"Threat database file '{path}' declares schema_version "
                f"'{version}', which is not supported by this loader. "
                f"Supported versions: {sorted(_SUPPORTED_SCHEMA_VERSIONS)}."
            )

        if not isinstance(document["definitions"], list):
            raise ThreatLoaderError(
                f"Threat database file '{path}' has an invalid "
                f"'definitions' value: expected an array, found "
                f"{self._type_name(document['definitions'])}."
            )

        if len(document["definitions"]) == 0:
            raise ThreatLoaderError(
                f"Threat database file '{path}' contains an empty "
                f"'definitions' array; at least one threat definition is "
                f"required."
            )

    # ------------------------------------------------------------------
    # Definition-level parsing and validation
    # ------------------------------------------------------------------

    def _parse_database_definitions(
        self,
        document: Dict[str, Any],
        path: Path,
        seen_ids: Dict[str, Path],
    ) -> List[ThreatDefinition]:
        """
        Parse and validate every definition entry in ``document``,
        registering each identifier in ``seen_ids`` to detect
        duplicates across databases.

        Returns
        -------
        List[ThreatDefinition]
            The enabled threat definitions found in ``document``, in
            declaration order. Disabled definitions are validated but
            omitted from the returned list.
        """
        parsed_definitions: List[ThreatDefinition] = []

        for index, entry in enumerate(document["definitions"]):
            self._validate_definition_structure(entry, index, path)

            definition_id = entry["id"]
            if definition_id in seen_ids:
                raise ThreatLoaderError(
                    f"Duplicate threat definition id '{definition_id}' found "
                    f"in '{path}'; it was already defined in "
                    f"'{seen_ids[definition_id]}'."
                )
            seen_ids[definition_id] = path

            threat_definition = self._build_threat_definition(entry, index, path)
            if threat_definition is not None:
                parsed_definitions.append(threat_definition)

        return parsed_definitions

    def _validate_definition_structure(
        self, entry: Any, index: int, path: Path
    ) -> None:
        """
        Validate that the definition at ``index`` in ``path`` has the
        expected shape and field types before construction.

        Raises
        ------
        ThreatLoaderError
            If ``entry`` is not an object, is missing a required key,
            or has a field of the wrong type.
        """
        location = f"definitions[{index}] in '{path}'"

        if not isinstance(entry, dict):
            raise ThreatLoaderError(
                f"Threat definition at {location} must be a JSON object; "
                f"found {self._type_name(entry)}."
            )

        for key in _REQUIRED_DEFINITION_KEYS:
            if key not in entry:
                raise ThreatLoaderError(
                    f"Threat definition at {location} is missing the "
                    f"required field '{key}'."
                )

        identifier = f"'{entry.get('id')}' ({location})"

        for key in ("id", "name", "description", "category", "severity"):
            value = entry[key]
            if not isinstance(value, str) or not value.strip():
                raise ThreatLoaderError(
                    f"Threat definition {identifier} has an invalid "
                    f"'{key}': expected a non-empty string, found "
                    f"{self._type_name(value)}."
                )

        if not isinstance(entry["node_types"], list):
            raise ThreatLoaderError(
                f"Threat definition {identifier} has an invalid "
                f"'node_types': expected an array, found "
                f"{self._type_name(entry['node_types'])}."
            )
        if len(entry["node_types"]) == 0:
            raise ThreatLoaderError(
                f"Threat definition {identifier} must declare at least "
                f"one entry in 'node_types'."
            )

        if not isinstance(entry["conditions"], list):
            raise ThreatLoaderError(
                f"Threat definition {identifier} has an invalid "
                f"'conditions': expected an array, found "
                f"{self._type_name(entry['conditions'])}."
            )
        if len(entry["conditions"]) == 0:
            raise ThreatLoaderError(
                f"Threat definition {identifier} must declare at least "
                f"one entry in 'conditions'."
            )

        if "enabled" in entry and not isinstance(entry["enabled"], bool):
            raise ThreatLoaderError(
                f"Threat definition {identifier} has an invalid "
                f"'enabled': expected a boolean, found "
                f"{self._type_name(entry['enabled'])}."
            )

    def _build_threat_definition(
        self, entry: Dict[str, Any], index: int, path: Path
    ) -> ThreatDefinition | None:
        """
        Construct a :class:`ThreatDefinition` from an already
        structurally validated ``entry``.

        Returns
        -------
        ThreatDefinition | None
            The constructed definition, or ``None`` if the definition
            is marked ``"enabled": false`` and should be omitted from
            the loader's output.
        """
        definition_id = entry["id"]
        location = f"definitions[{index}] in '{path}'"
        identifier = f"'{definition_id}' ({location})"

        enabled = entry.get("enabled", True)
        if enabled is False:
            return None

        category = self._parse_category(entry["category"], identifier)
        severity = self._parse_severity(entry["severity"], identifier)
        node_types = self._parse_node_types(entry["node_types"], identifier)
        conditions = self._parse_conditions(entry["conditions"], identifier)

        try:
            return ThreatDefinition(
                id=definition_id,
                name=entry["name"],
                description=entry["description"],
                category=category,
                severity=severity,
                node_types=node_types,
                conditions=conditions,
                enabled=enabled,
            )
        except ValueError as exc:
            raise ThreatLoaderError(
                f"Threat definition {identifier} failed domain validation: "
                f"{exc}"
            ) from exc

    def _parse_category(self, value: str, identifier: str) -> ThreatCategory:
        """
        Convert a raw category string into a :class:`ThreatCategory`.

        Raises
        ------
        ThreatLoaderError
            If ``value`` does not correspond to any known
            :class:`ThreatCategory` member.
        """
        try:
            return ThreatCategory(value)
        except ValueError as exc:
            valid_values = ", ".join(member.value for member in ThreatCategory)
            raise ThreatLoaderError(
                f"Threat definition {identifier} has an invalid 'category' "
                f"value '{value}'; expected one of: {valid_values}."
            ) from exc

    def _parse_severity(self, value: str, identifier: str) -> ThreatSeverity:
        """
        Convert a raw severity string into a :class:`ThreatSeverity`.

        Raises
        ------
        ThreatLoaderError
            If ``value`` does not correspond to any known
            :class:`ThreatSeverity` member.
        """
        try:
            return ThreatSeverity(value)
        except ValueError as exc:
            valid_values = ", ".join(member.value for member in ThreatSeverity)
            raise ThreatLoaderError(
                f"Threat definition {identifier} has an invalid 'severity' "
                f"value '{value}'; expected one of: {valid_values}."
            ) from exc

    def _parse_node_types(
        self, values: List[Any], identifier: str
    ) -> "frozenset[GraphNodeType]":
        """
        Convert a list of raw node-type strings into a
        ``FrozenSet[GraphNodeType]``.

        Raises
        ------
        ThreatLoaderError
            If any entry is not a string, or does not correspond to any
            known :class:`GraphNodeType` member.
        """
        node_types = set()
        for position, raw_value in enumerate(values):
            if not isinstance(raw_value, str) or not raw_value.strip():
                raise ThreatLoaderError(
                    f"Threat definition {identifier} has an invalid "
                    f"'node_types[{position}]': expected a non-empty "
                    f"string, found {self._type_name(raw_value)}."
                )
            try:
                node_types.add(GraphNodeType(raw_value))
            except ValueError as exc:
                valid_values = ", ".join(member.value for member in GraphNodeType)
                raise ThreatLoaderError(
                    f"Threat definition {identifier} has an invalid "
                    f"'node_types[{position}]' value '{raw_value}'; "
                    f"expected one of: {valid_values}."
                ) from exc

        return frozenset(node_types)

    # ------------------------------------------------------------------
    # Condition-level parsing and validation
    # ------------------------------------------------------------------

    def _parse_conditions(
        self, values: List[Any], identifier: str
    ) -> Tuple[ThreatCondition, ...]:
        """
        Convert a list of raw condition objects into a tuple of
        immutable :class:`ThreatCondition` instances.
        """
        return tuple(
            self._parse_condition(raw_condition, position, identifier)
            for position, raw_condition in enumerate(values)
        )

    def _parse_condition(
        self, raw_condition: Any, position: int, identifier: str
    ) -> ThreatCondition:
        """
        Validate and construct a single :class:`ThreatCondition` from
        raw JSON data.

        Raises
        ------
        ThreatLoaderError
            If ``raw_condition`` is not an object, is missing a
            required field, or has a field of the wrong type.
        """
        condition_location = f"conditions[{position}] of threat {identifier}"

        if not isinstance(raw_condition, dict):
            raise ThreatLoaderError(
                f"{condition_location} must be a JSON object; found "
                f"{self._type_name(raw_condition)}."
            )

        for key in _REQUIRED_CONDITION_KEYS:
            if key not in raw_condition:
                raise ThreatLoaderError(
                    f"{condition_location} is missing the required field "
                    f"'{key}'."
                )

        field_value = raw_condition["field"]
        if not isinstance(field_value, str) or not field_value.strip():
            raise ThreatLoaderError(
                f"{condition_location} has an invalid 'field': expected a "
                f"non-empty string, found {self._type_name(field_value)}."
            )

        operator_value = raw_condition["operator"]
        if not isinstance(operator_value, str) or not operator_value.strip():
            raise ThreatLoaderError(
                f"{condition_location} has an invalid 'operator': expected "
                f"a non-empty string, found {self._type_name(operator_value)}."
            )
        operator = self._parse_operator(operator_value, condition_location)

        comparison_value = self._parse_condition_value(
            raw_condition["value"], condition_location
        )

        try:
            return ThreatCondition(
                field=field_value,
                operator=operator,
                value=comparison_value,
            )
        except (TypeError, ValueError) as exc:
            raise ThreatLoaderError(
                f"{condition_location} failed domain validation: {exc}"
            ) from exc

    def _parse_operator(
        self, value: str, condition_location: str
    ) -> ConditionOperator:
        """
        Convert a raw operator string into a :class:`ConditionOperator`.

        Raises
        ------
        ThreatLoaderError
            If ``value`` does not correspond to any known
            :class:`ConditionOperator` member.
        """
        try:
            return ConditionOperator(value)
        except ValueError as exc:
            valid_values = ", ".join(member.value for member in ConditionOperator)
            raise ThreatLoaderError(
                f"{condition_location} has an invalid 'operator' value "
                f"'{value}'; expected one of: {valid_values}."
            ) from exc

    def _parse_condition_value(
        self, raw_value: Any, condition_location: str
    ) -> ConditionValue:
        """
        Validate that a raw condition value is one of the primitive
        JSON types accepted by :class:`ThreatCondition`.

        Raises
        ------
        ThreatLoaderError
            If ``raw_value`` is ``None``, an object, an array, or any
            other type not accepted as a condition value.
        """
        if not isinstance(raw_value, _VALID_CONDITION_VALUE_TYPES):
            raise ThreatLoaderError(
                f"{condition_location} has an invalid 'value': expected a "
                f"string, number, or boolean, found "
                f"{self._type_name(raw_value)}."
            )
        return raw_value

    # ------------------------------------------------------------------
    # Shared utilities
    # ------------------------------------------------------------------

    @staticmethod
    def _type_name(value: Any) -> str:
        """
        Return a human-readable type name for ``value``, suitable for
        inclusion in error messages.
        """
        if value is None:
            return "null"
        return type(value).__name__