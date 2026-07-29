"""
ooxml_engine
============

A research-oriented dependency-aware OOXML Content Disarm and
Reconstruction (CDR) engine.

The package is organized into distinct architectural layers:

    Builder
        ↓
    PackageGraph
        ↓
    GraphValidator
        ↓
    ThreatLoader
        ↓
    ThreatMatcherFactory
        ↓
    Engine
        ↓
    ExecutionPlan
        ↓
    Writer

The package entry points intentionally expose only the major
components of the engine. Internal implementation details remain
private to preserve architectural boundaries.
"""

from __future__ import annotations

from .graph_builder import Builder
from .graph_validator import GraphValidator
from .engine import Engine
from .writer import Writer

__version__ = "1.0.0"

__all__ = [
    "Builder",
    "GraphValidator",
    "Engine",
    "Writer",
]