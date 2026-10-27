"""
tests/test_pdf_flate_bomb.py
============================
Tests for PDF Flate decompression bomb defense and streaming payload validation.
"""

import zlib
import pytest
import pikepdf
from pathlib import Path
from core_engine.pdf.cdr_engine import PdfCDREngine
from core_engine.pdf.builder import PdfGraphBuilder
from core_engine.core.threats.enums import GraphNodeType


def test_pdf_flate_bomb_ratio_detection(tmp_path):
    """Test that PDF streams with abnormal compression ratio are detected and neutralized."""
    pdf = pikepdf.new()
    page = pdf.add_blank_page()

    # Create a stream with 2MB of zeroes compressed into ~2KB (> 1000:1 ratio)
    uncompressed = b"0" * (2 * 1024 * 1024)
    compressed = zlib.compress(uncompressed)
    
    stream = pdf.make_stream(compressed)
    stream.stream_dict[pikepdf.Name.Filter] = pikepdf.Name.FlateDecode
    stream.stream_dict[pikepdf.Name.Type] = pikepdf.Name.XObject
    stream.stream_dict[pikepdf.Name.Subtype] = pikepdf.Name.Form
    stream.stream_dict[pikepdf.Name.BBox] = pikepdf.Array([0, 0, 100, 100])

    page.Resources = pikepdf.Dictionary()
    page.Resources[pikepdf.Name.XObject] = pikepdf.Dictionary()
    page.Resources.XObject[pikepdf.Name.Fm1] = stream

    in_pdf_path = tmp_path / "flate_bomb.pdf"
    pdf.save(in_pdf_path)

    # Inspect through PdfGraphBuilder
    with pikepdf.open(in_pdf_path) as p:
        builder = PdfGraphBuilder(p)
        graph = builder.build()

        bomb_nodes = [
            nid for nid, data in graph.generic_nodes.items()
            if data.get("key") == "decompression_bomb"
        ]
        assert len(bomb_nodes) >= 1, "Expected decompression_bomb node in graph"


def test_pdf_flate_bomb_end_to_end_sanitization(tmp_path):
    """Test that PdfCDREngine flags and truncates the bomb stream in the sanitized output."""
    pdf = pikepdf.new()
    page = pdf.add_blank_page()

    uncompressed = b"A" * (1024 * 1024)  # 1MB
    compressed = zlib.compress(uncompressed)
    
    stream = pdf.make_stream(compressed)
    stream.stream_dict[pikepdf.Name.Filter] = pikepdf.Name.FlateDecode
    stream.stream_dict[pikepdf.Name.Type] = pikepdf.Name.XObject

    page.Resources = pikepdf.Dictionary()
    page.Resources[pikepdf.Name.XObject] = pikepdf.Dictionary()
    page.Resources.XObject[pikepdf.Name.Fm1] = stream

    in_pdf = tmp_path / "bomb_input.pdf"
    out_pdf = tmp_path / "bomb_output.pdf"
    pdf.save(in_pdf)

    engine = PdfCDREngine(disable_allowlist=True)
    report = engine.sanitize_with_report(str(in_pdf), str(out_pdf))

    # Threat matches should include PDF-FLATE-BOMB-001
    matched_ids = [m.definition.id for m in report.threat_matches]
    assert "PDF-FLATE-BOMB-001" in matched_ids

    # Output file must exist and be readable
    assert out_pdf.exists()
    with pikepdf.open(out_pdf) as sanitized:
        # Check that bomb streams in sanitized output have been truncated
        for obj in sanitized.objects:
            if isinstance(obj, pikepdf.Stream):
                assert len(obj.read_raw_bytes()) == 0


def test_pdf_filter_chain_excessive_length_detection(tmp_path):
    """Test that streams with > 2 chained filters are rejected as potential filter bombs."""
    pdf = pikepdf.new()
    page = pdf.add_blank_page()

    raw_data = b"Some harmless data"
    stream = pdf.make_stream(raw_data)
    # 3 chained filters
    stream.stream_dict[pikepdf.Name.Filter] = pikepdf.Array([
        pikepdf.Name.ASCII85Decode,
        pikepdf.Name.FlateDecode,
        pikepdf.Name.ASCIIHexDecode,
    ])
    page.Resources = pikepdf.Dictionary()
    page.Resources[pikepdf.Name.XObject] = pikepdf.Dictionary()
    page.Resources.XObject[pikepdf.Name.Fm1] = stream

    test_file = tmp_path / "chained_filters.pdf"
    pdf.save(test_file)

    with pikepdf.open(test_file) as p:
        builder = PdfGraphBuilder(p)
        graph = builder.build()

        bomb_nodes = [
            nid for nid, data in graph.generic_nodes.items()
            if data.get("key") == "decompression_bomb"
        ]
        assert len(bomb_nodes) >= 1


def test_pdf_normal_flate_stream_preserved(tmp_path):
    """Test that normal, benign Flate-compressed text/streams are preserved without false positives."""
    pdf = pikepdf.new()
    page = pdf.add_blank_page()

    # Normal text with healthy low compression ratio
    content_text = b"BT /F1 12 Tf 72 712 Td (Hello World Clean PDF) Tj ET"
    stream = pdf.make_stream(content_text)
    stream.stream_dict[pikepdf.Name.Filter] = pikepdf.Name.FlateDecode
    page.Contents = stream

    test_file = tmp_path / "normal_flate.pdf"
    out_file = tmp_path / "normal_flate_out.pdf"
    pdf.save(test_file)

    engine = PdfCDREngine(disable_allowlist=True)
    report = engine.sanitize_with_report(str(test_file), str(out_file))

    bomb_matches = [m for m in report.threat_matches if m.definition.id == "PDF-FLATE-BOMB-001"]
    assert len(bomb_matches) == 0, "Benign stream should not match decompression bomb rule"
