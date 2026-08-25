"""
ole_sanitizer.py — OLE2 Compound Binary File Threat Disarming and Reconstructor.

Excises VBA macro storages, embedded OLE native payloads, external monikers, and active code
from legacy Microsoft Office files (.ppt, .doc, .xls) and reconstructs clean OLE2 containers.
"""

from __future__ import annotations

import io
import os
import struct
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Set, Tuple

from ole_engine import (
    OLE_MAGIC,
    CFBReader,
    CFBDirEntry,
    STGTY_EMPTY,
    STGTY_STORAGE,
    STGTY_STREAM,
    STGTY_ROOT,
    FATSECT,
    FREESECT,
    ENDOFCHAIN,
)
from sanitizer import CDRReport, compute_sha256, risk, score
from workspace import get_user_sanitized_dir
from db import get_db

# Canonical Threat Stream Identifiers in OLE2
VBA_THREAT_NAMES = {
    "_VBA_PROJECT_CUR",
    "_VBA_PROJECT",
    "VBA",
    "dir",
    "PROJECT",
    "PROJECTwm",
    "Macros",
}

OLE_EMBEDDED_THREAT_NAMES = {
    "\x01Ole10Native",
    "\x01Ole10Item",
    "\x01Ole",
    "\x01CompObj",
    "Package",
    "\x03ObjInfo",
    "Equation Native",
}


@dataclass
class OLEThreatItem:
    name: str
    stream_size: int
    category: str
    description: str


class OLESanitizer:
    """
    Analyzes, disarms, and reconstructs legacy OLE2 Compound Document files.
    """

    def __init__(self, data: bytes):
        self.reader = CFBReader(data)
        self.threats: List[OLEThreatItem] = []
        self._preserved_streams: Dict[str, bytes] = {}

    def analyze_and_disarm(self) -> Tuple[Dict[str, bytes], List[OLEThreatItem]]:
        """
        Identify threat streams and extract benign document content.
        """
        for entry in self.reader.dir_entries:
            if not entry.is_stream or not entry.name:
                continue

            stream_name = entry.name
            normalized_name = stream_name.strip("\x00")

            # Check for VBA Macros
            if normalized_name in VBA_THREAT_NAMES or "vba" in normalized_name.lower():
                self.threats.append(
                    OLEThreatItem(
                        name=normalized_name,
                        stream_size=entry.stream_size,
                        category="Macro",
                        description=f"Excised VBA Macro code stream '{normalized_name}' ({entry.stream_size} bytes)",
                    )
                )
                continue

            # Check for Embedded Executable OLE Packages
            if normalized_name in OLE_EMBEDDED_THREAT_NAMES or "ole10" in normalized_name.lower():
                self.threats.append(
                    OLEThreatItem(
                        name=normalized_name,
                        stream_size=entry.stream_size,
                        category="EmbeddedObject",
                        description=f"Excised Embedded OLE Object / Payload '{normalized_name}' ({entry.stream_size} bytes)",
                    )
                )
                continue

            # Read and preserve legitimate presentation/document stream
            try:
                content = self.reader.read_stream(entry)
                self._preserved_streams[normalized_name] = content
            except Exception:
                pass

        return self._preserved_streams, self.threats

    def build_sanitized_ole(self, output_path: str | Path) -> None:
        """
        Reconstruct a deterministic, clean OLE2 Compound File Binary with zero active threats.
        """
        sector_size = 512
        sector_shift = 9
        mini_sector_shift = 6
        mini_sector_size = 64
        mini_cutoff = 4096

        # Organize streams into Mini-Stream and Regular Stream pools
        mini_streams: Dict[str, bytes] = {}
        regular_streams: Dict[str, bytes] = {}

        for name, data in self._preserved_streams.items():
            if len(data) < mini_cutoff:
                mini_streams[name] = data
            else:
                regular_streams[name] = data

        # Build Mini Stream container
        mini_container = bytearray()
        mini_fat_table: List[int] = []
        mini_stream_starts: Dict[str, int] = {}

        for name, data in mini_streams.items():
            start_mini_sec = len(mini_fat_table)
            mini_stream_starts[name] = start_mini_sec
            num_mini_secs = (len(data) + mini_sector_size - 1) // mini_sector_size
            padded = data.ljust(num_mini_secs * mini_sector_size, b"\x00")
            mini_container.extend(padded)

            for i in range(num_mini_secs):
                if i == num_mini_secs - 1:
                    mini_fat_table.append(ENDOFCHAIN)
                else:
                    mini_fat_table.append(start_mini_sec + i + 1)

        # Build Regular Sector Allocation Table (FAT) and Sector Pool
        sector_pool = bytearray()
        fat_table: List[int] = []

        def allocate_sectors(content: bytes) -> Tuple[int, int]:
            if not content:
                return (ENDOFCHAIN, 0)
            start_sec = len(fat_table)
            num_secs = (len(content) + sector_size - 1) // sector_size
            padded_content = content.ljust(num_secs * sector_size, b"\x00")
            sector_pool.extend(padded_content)

            for i in range(num_secs):
                if i == num_secs - 1:
                    fat_table.append(ENDOFCHAIN)
                else:
                    fat_table.append(start_sec + i + 1)
            return (start_sec, len(content))

        # Allocate Mini Stream Container in regular FAT
        mini_container_start, mini_container_len = allocate_sectors(bytes(mini_container))

        # Allocate Mini-FAT Table in regular FAT
        raw_mini_fat = bytearray()
        for val in mini_fat_table:
            raw_mini_fat.extend(struct.pack("<I", val))
        mini_fat_start, _ = allocate_sectors(bytes(raw_mini_fat))

        # Allocate Regular Streams
        regular_stream_starts: Dict[str, Tuple[int, int]] = {}
        for name, data in regular_streams.items():
            st, sz = allocate_sectors(data)
            regular_stream_starts[name] = (st, sz)

        # Build Directory Entries (128 bytes each)
        dir_entries_raw = bytearray()

        def make_dir_entry(
            name: str,
            entry_type: int,
            start_sec: int,
            stream_sz: int,
            child_id: int = -1,
            left_id: int = -1,
            right_id: int = -1,
        ) -> bytes:
            buf = bytearray(128)
            name_bytes = name.encode("utf-16le")[:62] + b"\x00\x00"
            buf[: len(name_bytes)] = name_bytes
            buf[64:66] = struct.pack("<H", len(name_bytes))
            buf[66] = entry_type
            buf[67] = 1  # Black node
            buf[68:72] = struct.pack("<i", left_id)
            buf[72:76] = struct.pack("<i", right_id)
            buf[76:80] = struct.pack("<i", child_id)
            buf[116:120] = struct.pack("<I", start_sec if start_sec != ENDOFCHAIN else 0xFFFFFFFE)
            buf[120:128] = struct.pack("<Q", stream_sz)
            return bytes(buf)

        all_names = list(self._preserved_streams.keys())

        # Root entry (id=0) points to mini stream container
        root_child = 1 if all_names else -1
        root_entry = make_dir_entry(
            "Root Entry",
            STGTY_ROOT,
            start_sec=mini_container_start,
            stream_sz=mini_container_len,
            child_id=root_child,
        )
        dir_entries_raw.extend(root_entry)

        # Add child stream entries linked as a binary tree (linear left-sibling chain)
        for i, name in enumerate(all_names):
            entry_id = i + 1
            left_id = entry_id + 1 if entry_id < len(all_names) else -1
            if name in mini_streams:
                st_sec = mini_stream_starts[name]
                sz = len(mini_streams[name])
            else:
                st_sec, sz = regular_stream_starts[name]

            entry_bytes = make_dir_entry(
                name=name,
                entry_type=STGTY_STREAM,
                start_sec=st_sec,
                stream_sz=sz,
                left_id=left_id,
            )
            dir_entries_raw.extend(entry_bytes)

        # Allocate Directory Stream
        dir_start, _ = allocate_sectors(bytes(dir_entries_raw))

        # Allocate FAT itself (reserve FAT sectors in FAT table)
        num_fat_sectors = (len(fat_table) * 4 + sector_size - 1) // sector_size + 1
        fat_start_sec = len(fat_table)
        for _ in range(num_fat_sectors):
            fat_table.append(FATSECT)

        # Assemble Raw FAT Sectors
        raw_fat = bytearray()
        for val in fat_table:
            raw_fat.extend(struct.pack("<I", val))
        raw_fat_padded = raw_fat.ljust(num_fat_sectors * sector_size, b"\xFF")
        sector_pool.extend(raw_fat_padded)

        # Build DIFAT Header Array
        difat = [FREESECT] * 109
        for i in range(min(num_fat_sectors, 109)):
            difat[i] = fat_start_sec + i

        # Construct 512-byte CFBF Header
        header_raw = bytearray(512)
        header_raw[:8] = OLE_MAGIC
        header_raw[8:24] = b"\x00" * 16  # CLSID
        header_raw[24:26] = struct.pack("<H", 0x003E)  # Minor ver 62
        header_raw[26:28] = struct.pack("<H", 0x0003)  # Major ver 3 (512-byte sectors)
        header_raw[28:30] = struct.pack("<H", 0xFFFE)  # Little endian
        header_raw[30:32] = struct.pack("<H", sector_shift)
        header_raw[32:34] = struct.pack("<H", mini_sector_shift)
        header_raw[44:48] = struct.pack("<I", num_fat_sectors)
        header_raw[48:52] = struct.pack("<I", dir_start)
        header_raw[56:60] = struct.pack("<I", mini_cutoff)
        header_raw[60:64] = struct.pack("<I", mini_fat_start if mini_fat_table else ENDOFCHAIN)
        header_raw[64:68] = struct.pack("<I", (len(raw_mini_fat) + sector_size - 1) // sector_size if mini_fat_table else 0)
        header_raw[68:72] = struct.pack("<I", ENDOFCHAIN)  # First DIFAT
        header_raw[72:76] = struct.pack("<I", 0)  # Num DIFAT sectors

        for i in range(109):
            header_raw[76 + i * 4 : 80 + i * 4] = struct.pack("<I", difat[i])

        # Write output atomic file
        out_p = Path(output_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        with open(out_p, "wb") as f:
            f.write(header_raw)
            f.write(sector_pool)


def sanitize_ole(
    input_path: str,
    output_path: str | None = None,
    user_id: int = 1,
    original_filename: str | None = None,
    existing_scan_id: int | None = None,
    db=None,
) -> Tuple[str, List[OLEThreatItem]]:
    """
    Sanitize an OLE2 Compound Binary document (.ppt, .doc, .xls) and record forensic detections.
    """
    own_db = False
    if db is None:
        db = get_db()
        own_db = True

    try:
        sha256 = compute_sha256(input_path)
        orig_name = original_filename or Path(input_path).name

        if output_path is None:
            sanitized_dir = get_user_sanitized_dir(user_id)
            output_path = str(sanitized_dir / f"{uuid.uuid4()}_{Path(orig_name).stem}_SANITIZED{Path(orig_name).suffix}")

        raw_bytes = Path(input_path).read_bytes()
        sanitizer = OLESanitizer(raw_bytes)
        preserved, threats = sanitizer.analyze_and_disarm()
        sanitizer.build_sanitized_ole(output_path)

        if existing_scan_id is not None:
            scan_id = existing_scan_id
            db.execute(
                """
                UPDATE scans
                SET sanitized_filename=?, output_path=?, sha256=?, detected_type='OLE', detected_subtype='OLE_COMPOUND'
                WHERE id=?
                """,
                (Path(output_path).name, output_path, sha256, scan_id),
            )
        else:
            cursor = db.execute(
                """
                INSERT INTO scans
                (user_id, original_filename, sanitized_filename, input_path,
                 output_path, total_score, sha256, risk_level,
                 detected_type, detected_subtype)
                VALUES (?, ?, ?, ?, ?, 0, ?, 'PENDING', 'OLE', 'OLE_COMPOUND')
                """,
                (user_id, orig_name, Path(output_path).name, input_path, output_path, sha256),
            )
            scan_id = cursor.lastrowid

        report = CDRReport(scan_id, db)

        for threat in threats:
            s = 90 if threat.category == "Macro" else 70
            report.total_score += s
            db.execute(
                """
                INSERT INTO detections
                (scan_id, item, location, reason, score, action, group_id, category, severity, threat_id)
                VALUES (?, ?, ?, ?, ?, 'REMOVED', ?, ?, 'HIGH', ?)
                """,
                (
                    scan_id,
                    threat.name,
                    "OLE2 Storage",
                    threat.description,
                    s,
                    report.group_id,
                    threat.category,
                    f"OLE_{threat.category.upper()}",
                ),
            )

        final_risk = risk(report.total_score)
        db.execute(
            "UPDATE scans SET total_score=?, risk_level=? WHERE id=?",
            (report.total_score, final_risk, scan_id),
        )
        db.commit()
        return output_path, threats
    finally:
        if own_db:
            db.close()
