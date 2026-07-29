I am working on a research-oriented redesign of an OOXML Content Disarm and Reconstruction (CDR) engine. This is an architectural refactoring of an existing procedural sanitizer into a modular, dependency-aware reconstruction framework. Treat this as a continuation of an ongoing architecture review rather than a new conversation.

Primary Goal

The objective is to replace feature-specific sanitization logic with a generic dependency-aware reconstruction engine that operates on an Intermediate Representation (IR) of an OOXML package.

The architecture is intentionally layered and should remain stable.

OOXML ZIP Package
│
▼
Builder
│
▼
PackageGraph (Intermediate Representation)
│
▼
GraphValidator
│
▼
ThreatMatchers
│
▼
Engine
│
▼
ExecutionPlan
│
▼
Writer
│
▼
Sanitized OOXML Package
Architectural Philosophy

This project is not intended to be another procedural sanitizer.

Instead:

The Builder parses an OOXML package exactly once.
The Builder constructs a complete dependency graph.
The Engine never parses XML.
The Engine only reasons over the graph.
The Writer performs all document modifications.
The Builder performs no sanitization.
The Engine performs no XML or ZIP manipulation.
The Writer performs no threat analysis.

The graph is the single source of truth throughout the pipeline.

Intermediate Representation

The PackageGraph represents the OOXML package.

It currently contains:

PackagePart
RelationshipPart
Relationship
ContentType
InlineReference
GraphEdge

Important architectural decisions:

All graph entities are immutable dataclasses.
Graph connectivity is represented explicitly through GraphEdge objects.
Relationship objects are graph nodes.
ContentType objects are first-class graph nodes.
InlineReference objects have unique identities.
Graph traversal uses adjacency indexes rather than linear scans.
Canonical node identifiers are generated using a NodeId helper.
The graph is intentionally independent of XML parsing, sanitization and reconstruction.
Current Progress

The Intermediate Representation (entities.py) is considered architecturally complete.

The Builder is mostly implemented.

Remaining Builder work involves:

OPC-compliant URI normalization
Correct InlineReference → Relationship resolution
Proper package root handling
Final graph validation improvements

The next major components are:

graph_validator.py
threat_matchers.py
execution_plan.py
engine.py
writer.py
Design Constraints

Do not redesign the architecture unless there is a genuine architectural flaw.

Preserve separation of concerns.

Avoid coupling components together.

Do not suggest procedural sanitization.

Do not suggest NetworkX.

Do not suggest modifying the graph inside the Engine.

The Engine should generate an ExecutionPlan rather than mutate the graph.

The Builder constructs the graph.

The Writer applies the ExecutionPlan.

Threat Rules

Threat definitions are currently planned as Python objects (ThreatMatchers).

YAML or JSON may be introduced later, but only after the architecture stabilizes.

The Engine should consume ThreatMatcher objects and remain agnostic to where they originate.

What I expect from you

Act as a senior software architect reviewing a research prototype.

Critically review every component for:

architectural correctness
OOXML compliance
dependency correctness
separation of concerns
scalability
maintainability
extensibility

Do not simply approve code because it works.

Point out flaws, edge cases, and better architectural approaches when appropriate.

When proposing improvements:

explain why the change is beneficial,
discuss trade-offs,
distinguish between essential fixes and optional refinements,
and indicate whether the improvement is worthwhile for a research prototype versus a production system.

Avoid unnecessary redesigns. If a component is mature, explicitly recommend freezing it and moving on.

Maintain continuity with the architecture described above throughout the discussion.

Additional Context

The project began as a procedural OOXML/PDF sanitizer. During the redesign, we introduced:

content-based file type detection
proper OOXML package modeling
dependency-aware reconstruction
immutable graph entities
canonical node identities
explicit graph traversal
separation between parsing, analysis, planning and writing

The goal is to produce a publishable research implementation rather than simply working software.
