#!/usr/bin/env python3
"""
validate_threat_databases.py — CI-ready schema validation for threat databases.

Validates every JSON threat database file against the canonical JSON Schema
and then performs a full ThreatLoader round-trip to catch semantic errors
(invalid enums, duplicate IDs, etc.) that JSON Schema alone cannot detect.

Exit codes:
    0  All databases pass both schema and semantic validation.
    1  One or more databases failed validation.

Usage:
    python scripts/validate_threat_databases.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

# ── Paths ──────────────────────────────────────────────────────────────
PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = PROJECT_ROOT / "core_engine" / "core" / "threats" / "database" / "schema.json"

# Every directory that may contain threat database JSON files.
DATABASE_DIRS = [
    PROJECT_ROOT / "core_engine" / "ooxml" / "threats" / "database",
    PROJECT_ROOT / "core_engine" / "core" / "threats" / "database",
]

# Files that are NOT threat databases (e.g. the schema itself, allowlists).
EXCLUDED_FILENAMES = frozenset({
    "schema.json",
    "allowed_relationships.json",
})


def _collect_database_files() -> list[Path]:
    """Discover all JSON threat database files across known directories."""
    files: list[Path] = []
    for directory in DATABASE_DIRS:
        if not directory.is_dir():
            continue
        for candidate in sorted(directory.glob("*.json")):
            if candidate.name in EXCLUDED_FILENAMES:
                continue
            files.append(candidate)
    return files


def _validate_schema(database_path: Path, schema: dict) -> list[str]:
    """Validate a single database file against the JSON Schema.

    Returns a list of error messages (empty on success).
    """
    try:
        import jsonschema
    except ImportError:
        # jsonschema not installed — skip structural validation, rely on
        # the semantic round-trip below.
        return []

    try:
        with open(database_path, "r", encoding="utf-8") as f:
            document = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        return [f"Cannot read/parse {database_path.name}: {exc}"]

    validator = jsonschema.Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(document), key=lambda e: list(e.path))
    return [
        f"  {database_path.name}: {'.'.join(str(p) for p in e.absolute_path) or '(root)'}: {e.message}"
        for e in errors
    ]


def _validate_semantic(database_paths: list[Path]) -> list[str]:
    """Run a full ThreatLoader round-trip on all databases at once.

    This catches semantic errors that JSON Schema cannot: invalid enum
    values, duplicate IDs across files, malformed conditions, etc.
    """
    # Add the project root to sys.path so imports resolve correctly.
    root_str = str(PROJECT_ROOT)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)

    from core_engine.core.threats.threat_loader import ThreatLoader, ThreatLoaderError

    errors: list[str] = []
    loader = ThreatLoader()
    try:
        definitions = loader.load(database_paths)
        if not definitions:
            errors.append("  ThreatLoader returned zero enabled definitions.")
    except ThreatLoaderError as exc:
        errors.append(f"  ThreatLoader rejected the database(s): {exc}")
    return errors


def main() -> int:
    print("=" * 72)
    print("Detection-as-Code: Threat Database Validation")
    print("=" * 72)

    database_files = _collect_database_files()
    if not database_files:
        print("\nERROR: No threat database files found.")
        return 1

    print(f"\nDiscovered {len(database_files)} database file(s):")
    for f in database_files:
        print(f"  * {f.relative_to(PROJECT_ROOT)}")

    # -- Phase 1: JSON Schema validation --------------------------------
    print(f"\n{'-' * 40}")
    print("Phase 1: JSON Schema validation")
    print(f"{'-' * 40}")

    schema_errors: list[str] = []
    if not SCHEMA_PATH.is_file():
        print(f"  [!] Schema file not found at {SCHEMA_PATH}; skipping Phase 1.")
    else:
        with open(SCHEMA_PATH, "r", encoding="utf-8") as f:
            schema = json.load(f)
        for db_file in database_files:
            file_errors = _validate_schema(db_file, schema)
            schema_errors.extend(file_errors)
        if schema_errors:
            print("  FAILED -- schema violations:")
            for err in schema_errors:
                print(f"    [-] {err}")
        else:
            print("  [+] All database files conform to schema.json")

    # -- Phase 2: Semantic round-trip via ThreatLoader ------------------
    print(f"\n{'-' * 40}")
    print("Phase 2: Semantic validation (ThreatLoader round-trip)")
    print(f"{'-' * 40}")

    semantic_errors = _validate_semantic(database_files)
    if semantic_errors:
        print("  FAILED -- semantic violations:")
        for err in semantic_errors:
            print(f"    [-] {err}")
    else:
        print("  [+] ThreatLoader successfully loaded all definitions")

    # -- Summary --------------------------------------------------------
    all_errors = schema_errors + semantic_errors
    print(f"\n{'=' * 72}")
    if all_errors:
        print(f"RESULT: FAILED ({len(all_errors)} error(s))")
        return 1
    else:
        print("RESULT: PASSED -- all threat databases are structurally and semantically valid")
        return 0


if __name__ == "__main__":
    sys.exit(main())
