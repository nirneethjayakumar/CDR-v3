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


def test_cve_2010_2883_font_sing_disarmed(tmp_path):
    """
    Test that a font stream carrying a CVE-2010-2883 SING table is detected as a threat
    and surgically disarmed by stripping the SING table and zeroing its payload.
    """
    import struct
    
    hdr = struct.pack(">4sHHHH", b"\x00\x01\x00\x00", 2, 32, 1, 0)
    rec_head = struct.pack(">4sIII", b"head", 1234, 44, 20)
    rec_sing = struct.pack(">4sIII", b"SING", 5678, 64, 40)
    dummy_head_data = b"H" * 20
    dummy_sing_payload = b"EXPLOIT_SHELLCODE_CVE_2010_2883" + b"\x90" * 8
    font_bytes = hdr + rec_head + rec_sing + dummy_head_data + dummy_sing_payload

    pdf = pikepdf.new()
    page = pdf.add_blank_page()
    compressed_font = zlib.compress(font_bytes)
    font_stream = pdf.make_stream(compressed_font)
    font_stream.stream_dict[pikepdf.Name.Filter] = pikepdf.Name.FlateDecode
    font_stream.stream_dict[pikepdf.Name.Type] = pikepdf.Name.Stream
    font_stream.stream_dict[pikepdf.Name.Length1] = len(font_bytes)

    page.Resources = pikepdf.Dictionary()
    page.Resources[pikepdf.Name.Font] = pikepdf.Dictionary()
    
    font_dict = pikepdf.Dictionary()
    font_dict[pikepdf.Name.Type] = pikepdf.Name.Font
    font_dict[pikepdf.Name.Subtype] = pikepdf.Name.TrueType
    font_dict[pikepdf.Name.FontFile2] = font_stream
    page.Resources.Font[pikepdf.Name("/F1")] = font_dict

    malicious_pdf = tmp_path / "cve_2010_2883_sample.pdf"
    sanitized_pdf = tmp_path / "cve_2010_2883_sanitized.pdf"
    pdf.save(malicious_pdf)

    engine = PdfCDREngine()
    report = engine.sanitize_with_report(str(malicious_pdf), str(sanitized_pdf))

    # Threat must be identified
    sing_threats = [m for m in report.threat_matches if m.definition.id == "PDF-FONT-SING-EXPLOIT-001"]
    assert len(sing_threats) >= 1, f"CVE-2010-2883 SING threat was not flagged: {report.threat_matches}"

    # Sanitized font must have SING table removed and payload purged
    with pikepdf.open(sanitized_pdf) as clean_pdf:
        clean_stream = clean_pdf.pages[0].Resources.Font[pikepdf.Name("/F1")].FontFile2
        decompressed_font = clean_stream.read_bytes()
        assert b"SING" not in decompressed_font, "SING table tag still present in sanitized font"
        assert b"EXPLOIT_SHELLCODE" not in decompressed_font, "Exploit payload still present in sanitized font"
        assert b"head" in decompressed_font, "Valid head table was corrupted"


def test_acroform_autoaction_hardened(tmp_path):
    """
    Test that AcroForm and Page auto-actions are stripped during CDR without corrupting the document.
    """
    pdf = pikepdf.new()
    page = pdf.add_blank_page()
    page_aa = pikepdf.Dictionary()
    act = pikepdf.Dictionary()
    act[pikepdf.Name.S] = pikepdf.Name.JavaScript
    page_aa[pikepdf.Name.O] = act
    page[pikepdf.Name.AA] = page_aa
    
    pdf.Root.AcroForm = pikepdf.Dictionary()
    pdf.Root.AcroForm.Fields = pikepdf.Array()

    test_pdf = tmp_path / "acroform_aa.pdf"
    sanitized_pdf = tmp_path / "acroform_aa_clean.pdf"
    pdf.save(test_pdf)

    engine = PdfCDREngine()
    engine.sanitize(str(test_pdf), str(sanitized_pdf))

    with pikepdf.open(sanitized_pdf) as clean_pdf:
        # Root.AcroForm should be removed because it had zero fields
        assert pikepdf.Name.AcroForm not in clean_pdf.Root
        # Page AA should be removed
        assert pikepdf.Name.AA not in clean_pdf.pages[0]


def test_url_content_stream_defanging_and_orphan_link_purge(tmp_path):
    """
    Test Technique 1: Content stream zero-width space injection breaks viewer auto-linking regexes,
    and orphan link annotations (empty bounding boxes) are 100% purged.
    """
    pdf = pikepdf.new()
    page = pdf.add_blank_page()

    # 1. Add interactive Link Annotation with malicious URI
    link_annot = pikepdf.Dictionary(
        Type=pikepdf.Name.Annot,
        Subtype=pikepdf.Name.Link,
        Rect=pikepdf.Array([100, 100, 250, 120]),
        A=pikepdf.Dictionary(
            S=pikepdf.Name.URI,
            URI="http://malicious-phish.com/login"
        )
    )
    page.Annots = pikepdf.Array([link_annot])

    # 2. Add visible plain text in content stream (both Tj and TJ operators)
    insts = [
        pikepdf.ContentStreamInstruction(pikepdf._core._ObjectList([]), pikepdf.Operator("BT")),
        pikepdf.ContentStreamInstruction(
            pikepdf._core._ObjectList([pikepdf.String("Visit http://malicious-phish.com/login now")]),
            pikepdf.Operator("Tj")
        ),
        pikepdf.ContentStreamInstruction(
            pikepdf._core._ObjectList([pikepdf.Array(["www.", -5, "bank-portal", -5, ".com"])]),
            pikepdf.Operator("TJ")
        ),
        pikepdf.ContentStreamInstruction(pikepdf._core._ObjectList([]), pikepdf.Operator("ET")),
    ]
    page.Contents = pdf.make_stream(pikepdf.unparse_content_stream(insts))

    test_pdf = tmp_path / "url_test.pdf"
    sanitized_pdf = tmp_path / "url_test_clean.pdf"
    pdf.save(test_pdf)

    # Sanitize
    engine = PdfCDREngine()
    report = engine.sanitize(str(test_pdf), str(sanitized_pdf))

    with pikepdf.open(sanitized_pdf) as clean_pdf:
        clean_page = clean_pdf.pages[0]

        # Invariant 1: Orphan Link Annotation must be completely purged from page.Annots
        assert pikepdf.Name.Annots not in clean_page, "Orphan link annotation box was not purged!"

        # Invariant 2: Content stream must have zero-width space (\u200B) injected into URLs
        clean_insts = pikepdf.parse_content_stream(clean_page)
        tj_found_zwsp = False
        t_j_found_zwsp = False

        for operands, op in clean_insts:
            if op == pikepdf.Operator("Tj"):
                text_content = str(operands[0])
                if "\u200b" in text_content and "http:" in text_content:
                    tj_found_zwsp = True
            elif op == pikepdf.Operator("TJ"):
                for item in operands[0]:
                    if isinstance(item, (str, bytes, pikepdf.String)):
                        if "\u200b" in str(item):
                            t_j_found_zwsp = True

        assert tj_found_zwsp, "Zero-width space was not injected into Tj URL!"
        assert t_j_found_zwsp, "Zero-width space was not injected into TJ array URL!"


