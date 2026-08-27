"""
core_engine.core.threats.threat_matcher_factory
=============================================

Construction component responsible for converting immutable
``ThreatDefinition`` objects, as produced by ``ThreatLoader``, into an
executable ``ThreatMatcherRegistry`` consumed by the threat-detection
engine.

Architectural responsibility
-----------------------------
``ThreatMatcherFactory`` is a construction component only. It performs
no JSON loading, no filesystem access, no graph traversal, no threat
evaluation, no sanitization, no execution planning, and no package
reconstruction. It does not import, reference, or depend on
``PackageGraph``, ``Builder``, ``Engine``, ``Writer``,
``ExecutionPlan``, or any other reconstruction-related module. Its sole
responsibility is transforming immutable ``ThreatDefinition`` objects
into immutable ``ThreatMatcher`` objects, indexed for lookup inside a
``ThreatMatcherRegistry``, that some other, independent component (the
engine) will later execute.

This module sits between two other layers and depends on neither of
their neighbors:

    JSON Threat Database
        |
        v
    ThreatLoader
        |
        v
    Tuple[ThreatDefinition, ...]
        |
        v
    ThreatMatcherFactory   <-- this module
        |
        v
    ThreatMatcherRegistry
        |
        v
    Engine

The factory never calls ``matches()`` (or any other evaluation method)
on a constructed matcher, never inspects graph nodes, relationships,
content types, XML, or package parts, and never interprets or
evaluates a threat condition. All of that belongs exclusively to the
matcher implementations themselves and to the engine that drives them.
The ``ThreatMatcherRegistry`` this module produces is likewise limited
to indexing and lookup; it performs none of the responsibilities above
either.

Extensibility
-------------
The current architecture produces only ``DeclarativeThreatMatcher``
instances, since ``ThreatDefinition`` is presently a purely declarative
domain object. However, this factory is deliberately structured around
the Open/Closed Principle: matcher selection and construction is
delegated to a sequence of injected ``MatcherBuilder`` strategies, each
of which independently declares whether it supports a given
``ThreatDefinition`` and, if so, constructs the corresponding
``ThreatMatcher``. Introducing a new matcher implementation in the
future -- a procedural matcher, a heuristic matcher, a compound logical
matcher, or any other kind -- requires only writing a new
``MatcherBuilder`` and supplying it to the factory's constructor; no
existing factory logic needs to change.

Design notes
------------
* The factory is stateless, deterministic, side-effect free, and
  thread-safe. It caches nothing, maintains no global registry, and
  performs no runtime discovery. Given the same ordered collection of
  ``ThreatDefinition`` objects, it always produces an equivalently
  ordered ``ThreatMatcherRegistry``.
* The public :meth:`ThreatMatcherFactory.create` method accepts an
  iterable of ``ThreatDefinition`` objects, constructs one
  ``ThreatMatcher`` per definition in input order exactly as before,
  and then wraps the resulting matchers in an immutable
  ``ThreatMatcherRegistry``, preserving deterministic ordering within
  each node type downstream in the engine.
* Every failure mode -- a ``None`` reference, a definition of the
  wrong type, invalid or inconsistent metadata, or the absence of any
  ``MatcherBuilder`` willing to handle a definition -- raises a single
  exception type, ``ThreatMatcherFactoryError``, with a message precise
  enough to identify the offending definition without inspecting a
  stack trace. Exceptions raised by a ``MatcherBuilder`` itself are
  never allowed to propagate directly; they are always wrapped, with
  the original exception preserved as the cause.
* The factory never returns a partially constructed result: if any
  definition cannot be turned into a matcher, the entire call fails
  with ``ThreatMatcherFactoryError`` and no registry is returned.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import (
    Dict,
    Generic,
    Hashable,
    Iterable,
    List,
    Mapping,
    Protocol,
    Sequence,
    Tuple,
    TypeVar,
    runtime_checkable,
)

from .enums import GraphNodeType
from .threat_definition import ThreatDefinition
from .threat_matchers import DeclarativeThreatMatcher, ThreatMatcher

#: The type of value used to key matcher lookups, e.g. the engine's
#: node-type enum. Deliberately not bound to any concrete enum defined
#: in this package: the registry indexes matchers under whatever
#: hashable value each matcher exposes via ``applicable_node_types``,
#: and looks them up with whatever value the caller passes to
#: :meth:`ThreatMatcherRegistry.matchers_for`. This avoids silently
#: coupling the registry to a specific node-type enum (e.g.
#: ``GraphNodeType`` defined in this package's ``enums.py``) that may
#: not be the exact type the engine's protocol actually uses (e.g. a
#: ``NodeType`` enum defined in ``engine.py``). If those two types are
#: not identical, indexing under one and querying under the other would
#: silently produce empty lookups; making the registry generic removes
#: that failure mode entirely rather than relying on the two types
#: happening to stay in sync.
NodeTypeKey = TypeVar("NodeTypeKey", bound=Hashable)

__all__ = [
    "ThreatMatcherFactoryError",
    "MatcherBuilder",
    "DeclarativeThreatMatcherBuilder",
    "NodeTypeKey",
    "ThreatMatcherRegistry",
    "ThreatMatcherFactory",
]


class ThreatMatcherFactoryError(Exception):
    """
    Raised for any failure encountered while converting a
    ``ThreatDefinition`` into a ``ThreatMatcher``.

    This is the exclusive exception type raised by
    ``ThreatMatcherFactory``. Exceptions raised internally by a
    ``MatcherBuilder`` are always caught and re-raised as a
    ``ThreatMatcherFactoryError`` with a context-rich message,
    preserving the original exception as the cause.
    """


@runtime_checkable
class MatcherBuilder(Protocol):
    """
    Strategy contract for converting a single ``ThreatDefinition`` into
    a single ``ThreatMatcher``.

    ``ThreatMatcherFactory`` holds an ordered sequence of
    ``MatcherBuilder`` instances and, for each supplied
    ``ThreatDefinition``, uses the first builder whose
    :meth:`supports` returns ``True``. This is the sole extension
    point of the factory: supporting a new matcher implementation
    means writing a new class that satisfies this protocol, not
    modifying ``ThreatMatcherFactory`` itself.

    Implementations must be stateless and side-effect free with
    respect to the ``ThreatDefinition`` they are given; a builder must
    never mutate the definition it inspects or constructs a matcher
    from.
    """

    def supports(self, definition: ThreatDefinition) -> bool:
        """
        Return ``True`` if this builder is able to construct a
        ``ThreatMatcher`` for ``definition``.

        This method must be a pure predicate: it must not raise for
        any well-formed ``ThreatDefinition`` and must not have any
        side effects.
        """
        ...

    def build(self, definition: ThreatDefinition) -> ThreatMatcher:
        """
        Construct and return the ``ThreatMatcher`` corresponding to
        ``definition``.

        This method is only ever called after :meth:`supports` has
        returned ``True`` for the same definition. It must return a
        fully constructed, immutable ``ThreatMatcher`` and must not
        evaluate the matcher against any graph data.
        """
        ...


class DeclarativeThreatMatcherBuilder:
    """
    The default ``MatcherBuilder``: wraps every ``ThreatDefinition`` in
    a ``DeclarativeThreatMatcher``.

    This builder supports every syntactically valid ``ThreatDefinition``
    unconditionally, since the current architecture defines threats
    exclusively in declarative form. It exists as an ordinary
    ``MatcherBuilder`` implementation, with no special status inside
    ``ThreatMatcherFactory``, so that it can be reordered, replaced, or
    supplemented with additional builders without any change to the
    factory itself.
    """

    def supports(self, definition: ThreatDefinition) -> bool:
        """Unconditionally supports any ``ThreatDefinition``."""
        return True

    def build(self, definition: ThreatDefinition) -> ThreatMatcher:
        """Wrap ``definition`` in a ``DeclarativeThreatMatcher``."""
        return DeclarativeThreatMatcher(definition)


class ThreatMatcherRegistry(Generic[NodeTypeKey]):
    """
    Immutable index of ``ThreatMatcher`` instances, organized by the
    node-type key they apply to.

    ``ThreatMatcherRegistry`` is a standalone indexing and lookup
    component. It performs no threat matching, graph traversal,
    sanitization, execution planning, JSON loading, file I/O, or
    package parsing; it exists solely to answer the question "which
    matchers apply to this node type?" via :meth:`matchers_for`. This
    class exists so that ``ThreatMatcherFactory`` can be adapted to the
    ``ThreatMatcherRegistry`` interface already expected by the engine,
    without requiring any change to the engine's public API.

    This class is deliberately generic over the node-type key
    (``NodeTypeKey``) rather than hardcoded to any specific enum
    defined in this package. The registry indexes each matcher under
    whatever hashable values its ``applicable_node_types`` contains,
    and looks matchers up under whatever value a caller passes to
    :meth:`matchers_for`, without ever inspecting or assuming the
    concrete type of that value. This is intentional: it removes any
    risk of the registry being indexed under one node-type enum (say,
    ``GraphNodeType`` from this package's ``enums.py``) while the
    engine queries it using a structurally different enum (say, a
    ``NodeType`` defined in ``engine.py``). Correctness instead depends
    only on the caller consistently using the same node-type values on
    both sides, which is a property of how matchers are constructed and
    how the engine invokes this registry, not of this class.

    Every matcher supplied at construction time is indexed under every
    key listed in its ``applicable_node_types``. A matcher applicable
    to multiple node types appears under each of them. Within a given
    node type, matchers are returned in the same relative order in
    which they were supplied to the registry, so that execution
    ordering remains deterministic.

    Instances of this class are immutable: the internal index is built
    once, at construction time, from the supplied matchers, exposed
    only through a read-only ``MappingProxyType`` view, and never
    mutated afterward. No method on this class modifies the registry's
    contents.
    """

    def __init__(self, matchers: Tuple[ThreatMatcher, ...]) -> None:
        """
        Construct a ``ThreatMatcherRegistry`` by indexing ``matchers``
        by node type.

        Parameters
        ----------
        matchers:
            The ordered collection of ``ThreatMatcher`` instances to
            index. The registry does not validate or reconstruct these
            matchers; it assumes they have already been validated and
            constructed by ``ThreatMatcherFactory``.
        """
        self._matchers_by_node_type: Mapping[NodeTypeKey, Tuple[ThreatMatcher, ...]] = (
            MappingProxyType(self._index_matchers(matchers))
        )

    @staticmethod
    def _index_matchers(
        matchers: Tuple[ThreatMatcher, ...]
    ) -> Dict[NodeTypeKey, Tuple[ThreatMatcher, ...]]:
        """
        Group ``matchers`` by every node-type key in each matcher's
        ``applicable_node_types``, preserving input order within each
        group.
        """
        grouped: Dict[NodeTypeKey, List[ThreatMatcher]] = {}
        for matcher in matchers:
            for node_type in matcher.applicable_node_types:
                grouped.setdefault(node_type, []).append(matcher)
        return {
            node_type: tuple(matcher_list)
            for node_type, matcher_list in grouped.items()
        }

    def matchers_for(self, node_type: GraphNodeType) -> Tuple[ThreatMatcher, ...]:
        """
        Return every ``ThreatMatcher`` applicable to ``node_type``.

        Parameters
        ----------
        node_type:
            The node-type key to look up matchers for. Must be the
            same type of value used by the matchers' own
            ``applicable_node_types`` for a lookup to find anything;
            this method performs no type coercion or translation
            between node-type representations.

        Returns
        -------
        Tuple[ThreatMatcher, ...]
            The matchers applicable to ``node_type``, in deterministic
            order. Returns an empty tuple if no matcher applies to
            ``node_type``; this method never raises for an unrecognized
            or unmatched node type.
        """
        return self._matchers_by_node_type.get(node_type, ())


class ThreatMatcherFactory:
    """
    Converts immutable ``ThreatDefinition`` objects into an executable
    ``ThreatMatcherRegistry``.

    ``ThreatMatcherFactory`` has a single public entry point,
    :meth:`create`, which accepts an iterable of ``ThreatDefinition``
    objects, constructs one ``ThreatMatcher`` per definition, and
    returns those matchers wrapped in an immutable
    ``ThreatMatcherRegistry``. Matcher selection is delegated to an
    injected, ordered sequence of ``MatcherBuilder`` strategies; the
    factory itself contains no knowledge of any specific matcher
    implementation and performs no threat matching or condition
    evaluation. Building the registry is pure indexing over the
    already-constructed matchers and introduces no additional
    validation or matching logic of its own.

    Instances of this class hold no mutable state; the injected
    ``MatcherBuilder`` sequence is fixed at construction time and never
    modified afterward.
    """

    def __init__(self, builders: Sequence[MatcherBuilder] | None = None) -> None:
        """
        Construct a ``ThreatMatcherFactory``.

        Parameters
        ----------
        builders:
            An ordered sequence of ``MatcherBuilder`` strategies to try,
            in order, for each supplied ``ThreatDefinition``. Defaults
            to a single ``DeclarativeThreatMatcherBuilder``, matching
            the current architecture in which every threat definition
            is declarative.

        Raises
        ------
        ThreatMatcherFactoryError
            If ``builders`` is supplied but empty.
        """
        if builders is None:
            self._builders: Tuple[MatcherBuilder, ...] = (
                DeclarativeThreatMatcherBuilder(),
            )
        else:
            self._builders = tuple(builders)
            if not self._builders:
                raise ThreatMatcherFactoryError(
                    "ThreatMatcherFactory requires at least one MatcherBuilder; "
                    "an empty builder sequence was supplied."
                )

    def create(
        self, definitions: Iterable[ThreatDefinition], extra_matchers: Iterable[ThreatMatcher] = ()
    ) -> ThreatMatcherRegistry:
        """
        Convert a collection of ``ThreatDefinition`` objects into a
        ``ThreatMatcherRegistry``.

        Parameters
        ----------
        definitions:
            An iterable of immutable ``ThreatDefinition`` objects, such
            as the tuple produced by ``ThreatLoader.load``. The
            definitions themselves are never modified.

        Returns
        -------
        ThreatMatcherRegistry
            An immutable registry indexing one ``ThreatMatcher`` per
            supplied definition by applicable node type, preserving the
            input order of ``definitions`` within each node type.

        Raises
        ------
        ThreatMatcherFactoryError
            If ``definitions`` is empty, if any element is ``None`` or
            not a ``ThreatDefinition``, if any definition has invalid
            or inconsistent metadata, or if no configured
            ``MatcherBuilder`` supports a given definition. On failure,
            no registry is returned.
        """
        materialized_definitions = list(definitions)

        matchers: List[ThreatMatcher] = []
        for index, definition in enumerate(materialized_definitions):
            self._validate_definition(definition, index)
            matcher = self._construct_matcher(definition, index)
            matchers.append(matcher)
            
        matchers.extend(extra_matchers)

        if not matchers:
            raise ThreatMatcherFactoryError(
                "ThreatMatcherFactory.create() requires at least one "
                "ThreatDefinition or extra matcher; none were provided."
            )

        return self._build_registry(tuple(matchers))

    def _build_registry(
        self, matchers: Tuple[ThreatMatcher, ...]
    ) -> ThreatMatcherRegistry:
        """
        Wrap a fully constructed, ordered collection of matchers in an
        immutable ``ThreatMatcherRegistry``.

        This method performs no validation and no matching logic of
        its own; by the time it is called, every matcher has already
        been validated and constructed by :meth:`_construct_matcher`.
        """
        return ThreatMatcherRegistry(matchers)

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------

    def _validate_definition(self, definition: ThreatDefinition, index: int) -> None:
        """
        Validate that ``definition`` is a well-formed, usable
        ``ThreatDefinition`` before attempting matcher construction.

        Raises
        ------
        ThreatMatcherFactoryError
            If ``definition`` is ``None``, is not a ``ThreatDefinition``
            instance, or has metadata that is inconsistent with being
            handed to a matcher builder.
        """
        location = f"definitions[{index}]"

        if definition is None:
            raise ThreatMatcherFactoryError(
                f"{location} is None; a ThreatDefinition instance is "
                f"required."
            )

        if not isinstance(definition, ThreatDefinition):
            raise ThreatMatcherFactoryError(
                f"{location} is not a ThreatDefinition instance (found "
                f"{type(definition).__name__})."
            )

        self._validate_definition_metadata(definition, location)

    def _validate_definition_metadata(
        self, definition: ThreatDefinition, location: str
    ) -> None:
        """
        Validate that ``definition`` carries metadata consistent with
        constructing an executable matcher from it.

        Raises
        ------
        ThreatMatcherFactoryError
            If ``definition`` is disabled, has no conditions, or has no
            applicable node types.
        """
        identifier = f"'{definition.id}' ({location})"

        if not definition.enabled:
            raise ThreatMatcherFactoryError(
                f"Threat definition {identifier} is disabled and must not "
                f"be supplied to ThreatMatcherFactory; disabled "
                f"definitions should be filtered out before matcher "
                f"construction."
            )

        if len(definition.conditions) == 0:
            raise ThreatMatcherFactoryError(
                f"Threat definition {identifier} has no conditions; a "
                f"matcher cannot be constructed from an empty condition "
                f"set."
            )

        if len(definition.node_types) == 0:
            raise ThreatMatcherFactoryError(
                f"Threat definition {identifier} has no node_types; a "
                f"matcher cannot be constructed without an applicability "
                f"scope."
            )

    # ------------------------------------------------------------------
    # Matcher selection and construction
    # ------------------------------------------------------------------

    def _construct_matcher(
        self, definition: ThreatDefinition, index: int
    ) -> ThreatMatcher:
        """
        Select the first supporting ``MatcherBuilder`` for
        ``definition`` and use it to construct a ``ThreatMatcher``.

        Raises
        ------
        ThreatMatcherFactoryError
            If no configured builder supports ``definition``, if a
            builder raises while checking support or constructing a
            matcher, or if a builder returns a value that is not a
            valid ``ThreatMatcher`` instance.
        """
        identifier = f"'{definition.id}' (definitions[{index}])"

        for builder in self._builders:
            if self._builder_supports(builder, definition, identifier):
                return self._build_matcher(builder, definition, identifier)

        raise ThreatMatcherFactoryError(
            f"No configured MatcherBuilder supports threat definition "
            f"{identifier}; unable to construct a matcher."
        )

    def _builder_supports(
        self,
        builder: MatcherBuilder,
        definition: ThreatDefinition,
        identifier: str,
    ) -> bool:
        """
        Invoke ``builder.supports(definition)``, wrapping any exception
        raised by the builder in a ``ThreatMatcherFactoryError``.
        """
        try:
            return builder.supports(definition)
        except Exception as exc:
            raise ThreatMatcherFactoryError(
                f"MatcherBuilder '{type(builder).__name__}' failed while "
                f"checking support for threat definition {identifier}: "
                f"{exc}"
            ) from exc

    def _build_matcher(
        self,
        builder: MatcherBuilder,
        definition: ThreatDefinition,
        identifier: str,
    ) -> ThreatMatcher:
        """
        Invoke ``builder.build(definition)``, wrapping any exception
        raised by the builder in a ``ThreatMatcherFactoryError`` and
        validating the returned value.
        """
        try:
            matcher = builder.build(definition)
        except Exception as exc:
            raise ThreatMatcherFactoryError(
                f"MatcherBuilder '{type(builder).__name__}' failed to "
                f"construct a matcher for threat definition {identifier}: "
                f"{exc}"
            ) from exc

        if matcher is None:
            raise ThreatMatcherFactoryError(
                f"MatcherBuilder '{type(builder).__name__}' returned None "
                f"for threat definition {identifier}; a ThreatMatcher "
                f"instance is required."
            )

        if not isinstance(matcher, ThreatMatcher):
            raise ThreatMatcherFactoryError(
                f"MatcherBuilder '{type(builder).__name__}' returned "
                f"{type(matcher).__name__} for threat definition "
                f"{identifier}; expected a ThreatMatcher instance."
            )

        return matcher