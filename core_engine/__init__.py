"""
core_engine
============

A research-oriented dependency-aware Content Disarm and
Reconstruction (CDR) engine.

The package is organized into distinct architectural layers:

    Builder (OOXML / PDF)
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
    Writer (OOXML / PDF)
"""

from __future__ import annotations

__version__ = "1.0.0"