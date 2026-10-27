"""
tests/test_hardening_security.py — Unit & Integration Tests for Security Hardening & Rate Limiting.

Validates:
1. Zip bomb detection (ratio, bytes limit, member count, path traversal in archive).
2. Hardened XML parsing (XXE & entity expansion prevention).
3. Temporary file orphan cleanup.
4. Configurable rate limiting storage, burst limits, and concurrency management.
"""

from __future__ import annotations

import io
import time
import zipfile
import pytest
from pathlib import Path

from rate_limiter import RateLimiterConfig, InMemoryRateLimiterStorage
from security import (
    ZipSecurityError,
    XMLSecurityError,
    inspect_zip_archive,
    safe_parse_xml,
    sweep_orphaned_temp_files,
    verify_safe_path,
)


def test_zip_bomb_ratio_detection(tmp_path):
    """Test that zip archives exceeding max compression ratio are rejected."""
    zip_path = tmp_path / "bomb.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        # 1MB of zeroes compresses to very few bytes
        z.writestr("zeroes.bin", b"0" * 1024 * 1024)

    # Low compression ratio threshold (e.g. 10.0) should trigger ZipSecurityError
    with pytest.raises(ZipSecurityError, match="Zip bomb detected"):
        inspect_zip_archive(zip_path, max_compression_ratio=10.0)


def test_zip_bomb_uncompressed_bytes_limit(tmp_path):
    """Test that zip archives exceeding total uncompressed payload limit are rejected."""
    zip_path = tmp_path / "large_uncompressed.zip"
    with zipfile.ZipFile(zip_path, "w") as z:
        z.writestr("file1.txt", b"A" * 500)
        z.writestr("file2.txt", b"B" * 600)

    # Total 1100 bytes > limit 1000 bytes
    with pytest.raises(ZipSecurityError, match="Archive uncompressed size"):
        inspect_zip_archive(zip_path, max_total_uncompressed_bytes=1000)


def test_zip_member_count_limit(tmp_path):
    """Test that zip archives with too many members are rejected."""
    zip_path = tmp_path / "many_members.zip"
    with zipfile.ZipFile(zip_path, "w") as z:
        for i in range(15):
            z.writestr(f"file_{i}.txt", f"data {i}")

    with pytest.raises(ZipSecurityError, match="Archive member count"):
        inspect_zip_archive(zip_path, max_entries=10)


def test_zip_path_traversal_entry_rejection(tmp_path):
    """Test that zip entries with path traversal patterns are rejected."""
    zip_path = tmp_path / "traversal.zip"
    with zipfile.ZipFile(zip_path, "w") as z:
        z.writestr("../etc/passwd", "root:x:0:0:root:/root:/bin/bash")

    with pytest.raises(ZipSecurityError, match="dangerous path traversal pattern"):
        inspect_zip_archive(zip_path)


def test_safe_xml_parsing_valid():
    """Test valid XML parsing under hardened parser."""
    valid_xml = "<root><child key='val'>Hello World</child></root>"
    elem = safe_parse_xml(valid_xml)
    assert elem.tag == "root"
    assert elem.find("child").text == "Hello World"


def test_safe_xml_parsing_xxe_rejection():
    """Test that DTD and custom entity declarations are rejected."""
    xxe_xml = """<?xml version="1.0"?>
    <!DOCTYPE foo [
      <!ELEMENT foo ANY >
      <!ENTITY xxe SYSTEM "file:///etc/passwd" >]>
    <foo>&xxe;</foo>"""

    with pytest.raises(XMLSecurityError, match="DOCTYPE declarations and custom DTD entities are prohibited"):
        safe_parse_xml(xxe_xml)


def test_orphaned_temp_file_sweeper(tmp_path):
    """Test automated temporary file orphan cleanup."""
    old_file = tmp_path / "old_temp.tmp"
    old_file.write_text("old data")

    new_file = tmp_path / "new_temp.tmp"
    new_file.write_text("new data")

    # Artificially modify mtime of old_file to 2 hours ago
    past_time = time.time() - 7200
    import os
    os.utime(old_file, (past_time, past_time))

    cleaned = sweep_orphaned_temp_files(tmp_path, max_age_seconds=3600)
    assert cleaned == 1
    assert not old_file.exists()
    assert new_file.exists()


def test_configurable_rate_limiter_storage():
    """Test RateLimiterStorage burst limits and concurrency acquisition."""
    storage = InMemoryRateLimiterStorage()

    # 1. Burst limit test: 2 requests in 1 second window
    allowed1, _, _ = storage.is_allowed("api", "client_1", limit=100, window_sec=60, burst_limit=2)
    allowed2, _, _ = storage.is_allowed("api", "client_1", limit=100, window_sec=60, burst_limit=2)
    allowed3, _, _ = storage.is_allowed("api", "client_1", limit=100, window_sec=60, burst_limit=2)

    assert allowed1 is True
    assert allowed2 is True
    assert allowed3 is False  # 3rd burst request within 1s rejected

    # 2. Concurrency acquisition test
    c1 = storage.acquire_concurrent("user_42", max_concurrent=2)
    c2 = storage.acquire_concurrent("user_42", max_concurrent=2)
    c3 = storage.acquire_concurrent("user_42", max_concurrent=2)

    assert c1 is True
    assert c2 is True
    assert c3 is False  # Exceeds max_concurrent=2

    storage.release_concurrent("user_42")
    c4 = storage.acquire_concurrent("user_42", max_concurrent=2)
    assert c4 is True  # Slot released, now allowed


def test_safe_xml_parsing_excessive_nesting_rejection():
    """Test that XML payloads exceeding depth ceiling are rejected."""
    # Build deeply nested XML: <tag><tag>... 60 deep ...</tag></tag>
    depth = 60
    nested_xml = ("<item>" * depth) + "payload" + ("</item>" * depth)
    with pytest.raises(XMLSecurityError, match="XML nesting depth"):
        safe_parse_xml(nested_xml)


def test_safe_xml_parsing_attribute_bloat_rejection():
    """Test that XML elements with excessive attribute counts are rejected."""
    # Build tag with 250 attributes (limit is 200)
    attrs = " ".join([f'attr_{i}="{i}"' for i in range(250)])
    bloated_xml = f"<root {attrs}>content</root>"
    with pytest.raises(XMLSecurityError, match="attribute count"):
        safe_parse_xml(bloated_xml)


def test_safe_xml_parsing_namespace_flood_rejection():
    """Test that XML with excessive distinct namespaces is rejected."""
    # Build XML with 60 distinct namespaces (limit is 50)
    ns_tags = "".join([f'<ns{i}:tag xmlns:ns{i}="http://example.com/ns{i}"/>' for i in range(60)])
    flooded_xml = f"<root>{ns_tags}</root>"
    with pytest.raises(XMLSecurityError, match="declared namespace count"):
        safe_parse_xml(flooded_xml)
