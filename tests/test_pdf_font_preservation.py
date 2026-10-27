"""
tests/test_pdf_font_preservation.py
===================================
Tests ensuring that legitimate PDF font streams (TrueType, CID, CMap)
and standard images (JPEG/DCTDecode) are preserved without false-positive disarming.
"""

import zlib
import pytest
import pikepdf
from pathlib import Path
from core_engine.pdf.builder import PdfGraphBuilder
from core_engine.pdf.cdr_engine import PdfCDREngine


def test_embedded_font_stream_preserved(tmp_path):
    """
    Test that embedded font streams with /Length1 and /Type /Stream
    are recognized as safe font streams and NOT flagged as PDF-UNKNOWN-STREAM.
    """
    pdf = pikepdf.new()
    page = pdf.add_blank_page()

    # Create synthetic font stream
    font_bytes = b"\x00\x01\x00\x00" + b"\x00" * 2000
    compressed_font = zlib.compress(font_bytes)
    font_stream = pdf.make_stream(compressed_font)
    font_stream.stream_dict[pikepdf.Name.Filter] = pikepdf.Name.FlateDecode
    font_stream.stream_dict[pikepdf.Name.Type] = pikepdf.Name.Stream
    font_stream.stream_dict[pikepdf.Name.Length1] = len(font_bytes)

    # Attach to page resources
    page.Resources = pikepdf.Dictionary()
    page.Resources[pikepdf.Name.Font] = pikepdf.Dictionary()
    
    font_dict = pikepdf.Dictionary()
    font_dict[pikepdf.Name.Type] = pikepdf.Name.Font
    font_dict[pikepdf.Name.Subtype] = pikepdf.Name.TrueType
    font_dict[pikepdf.Name.FontFile2] = font_stream
    page.Resources.Font[pikepdf.Name("/F1")] = font_dict

    test_pdf = tmp_path / "font_test.pdf"
    pdf.save(test_pdf)

    with pikepdf.open(test_pdf) as p:
        builder = PdfGraphBuilder(p)
        graph = builder.build()

        unknown_streams = [
            nid for nid, data in graph.generic_nodes.items()
            if data.get("key") == "unknown_stream"
        ]
        assert len(unknown_streams) == 0, f"Font stream was unexpectedly flagged: {unknown_streams}"


def test_dctdecode_jpeg_image_preserved(tmp_path):
    """
    Test that DCTDecode (JPEG) image streams do not cause unfilterable decompression
    errors and are safely preserved.
    """
    pdf = pikepdf.new()
    page = pdf.add_blank_page()

    # Minimal JPEG header
    jpeg_bytes = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"
    img_stream = pdf.make_stream(jpeg_bytes)
    img_stream.stream_dict[pikepdf.Name.Type] = pikepdf.Name.XObject
    img_stream.stream_dict[pikepdf.Name.Subtype] = pikepdf.Name.Image
    img_stream.stream_dict[pikepdf.Name.Filter] = pikepdf.Name.DCTDecode
    img_stream.stream_dict[pikepdf.Name.Width] = 10
    img_stream.stream_dict[pikepdf.Name.Height] = 10
    img_stream.stream_dict[pikepdf.Name.ColorSpace] = pikepdf.Name.DeviceRGB
    img_stream.stream_dict[pikepdf.Name.BitsPerComponent] = 8

    page.Resources = pikepdf.Dictionary()
    page.Resources[pikepdf.Name.XObject] = pikepdf.Dictionary()
    page.Resources.XObject[pikepdf.Name("/Im1")] = img_stream

    test_pdf = tmp_path / "jpeg_test.pdf"
    pdf.save(test_pdf)

    with pikepdf.open(test_pdf) as p:
        builder = PdfGraphBuilder(p)
        graph = builder.build()

        malformed_streams = [
            nid for nid, data in graph.generic_nodes.items()
            if data.get("key") == "malformed_stream"
        ]
        assert len(malformed_streams) == 0, f"JPEG stream was flagged as malformed: {malformed_streams}"
