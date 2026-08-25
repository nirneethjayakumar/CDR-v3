"""
ole_engine.py — Pure-Python OLE2 Compound File Binary Format (MS-CFB) Parser.

Implements full binary parsing for Microsoft Compound File Binary Format (v3 & v4)
used in legacy Office formats (.ppt, .doc, .xls) without external C dependencies.
"""

from __future__ import annotations

import io
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# Magic signature for OLE2 Compound Document
OLE_MAGIC = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"

# Special Sector Identifiers
DIFSECT = 0xFFFFFFFC
FATSECT = 0xFFFFFFFD
ENDOFCHAIN = 0xFFFFFFFE
FREESECT = 0xFFFFFFFF

# Directory Entry Types
STGTY_EMPTY = 0
STGTY_STORAGE = 1
STGTY_STREAM = 2
STGTY_LOCKBYTES = 3
STGTY_PROPERTY = 4
STGTY_ROOT = 5


class CFBError(Exception):
    """Base exception for Compound File Binary parsing errors."""
    pass


@dataclass
class CFBHeader:
    """Header of a Compound File Binary Format document."""
    minor_version: int
    major_version: int
    byte_order: int
    sector_shift: int
    mini_sector_shift: int
    num_dir_sectors: int
    num_fat_sectors: int
    first_dir_sector: int
    txn_signature: int
    mini_stream_cutoff: int
    first_mini_fat_sector: int
    num_mini_fat_sectors: int
    first_difat_sector: int
    num_difat_sectors: int
    difat_entries: List[int]

    @property
    def sector_size(self) -> int:
        return 1 << self.sector_shift

    @property
    def mini_sector_size(self) -> int:
        return 1 << self.mini_sector_shift


@dataclass
class CFBDirEntry:
    """A 128-byte directory entry in the compound document."""
    entry_id: int
    name: str
    entry_type: int
    color_flag: int
    left_sibling_id: int
    right_sibling_id: int
    child_id: int
    clsid: bytes
    state_flags: int
    created_time: int
    modified_time: int
    start_sector: int
    stream_size: int

    @property
    def is_stream(self) -> bool:
        return self.entry_type == STGTY_STREAM

    @property
    def is_storage(self) -> bool:
        return self.entry_type in (STGTY_STORAGE, STGTY_ROOT)


class CFBReader:
    """
    Parser for OLE2 Compound File Binary Format containers.
    """

    def __init__(self, data: bytes):
        if len(data) < 512:
            raise CFBError("File too small to be a valid OLE2 compound document.")
        if not data.startswith(OLE_MAGIC):
            raise CFBError("Invalid OLE2 compound document signature.")

        self._data = data
        self.header = self._parse_header()
        self.fat = self._build_fat()
        self.dir_entries = self._parse_directory_entries()
        self.mini_fat = self._build_mini_fat()

    def _parse_header(self) -> CFBHeader:
        raw = self._data[:512]
        (
            magic,
            clsid,
            minor_ver,
            major_ver,
            byte_order,
            sec_shift,
            mini_sec_shift,
            reserved,
            num_dir_sectors,
            num_fat_sectors,
            first_dir_sector,
            txn_sig,
            mini_cutoff,
            first_mini_fat,
            num_mini_fat,
            first_difat,
            num_difat,
        ) = struct.unpack("<8s16sHHHHH6sIIIIIIIII", raw[:76])

        if byte_order != 0xFFFE:
            raise CFBError("Unsupported byte order (only Little-Endian is supported).")

        difat_entries = [
            struct.unpack("<I", raw[76 + i * 4 : 80 + i * 4])[0]
            for i in range(109)
        ]

        return CFBHeader(
            minor_version=minor_ver,
            major_version=major_ver,
            byte_order=byte_order,
            sector_shift=sec_shift,
            mini_sector_shift=mini_sec_shift,
            num_dir_sectors=num_dir_sectors,
            num_fat_sectors=num_fat_sectors,
            first_dir_sector=first_dir_sector,
            txn_signature=txn_sig,
            mini_stream_cutoff=mini_cutoff,
            first_mini_fat_sector=first_mini_fat,
            num_mini_fat_sectors=num_mini_fat,
            first_difat_sector=first_difat,
            num_difat_sectors=num_difat,
            difat_entries=[x for x in difat_entries if x not in (FREESECT, ENDOFCHAIN)],
        )

    def _get_sector_offset(self, sector_id: int) -> int:
        return (sector_id + 1) * self.header.sector_size

    def _read_sector(self, sector_id: int) -> bytes:
        offset = self._get_sector_offset(sector_id)
        return self._data[offset : offset + self.header.sector_size]

    def _build_fat(self) -> List[int]:
        fat_sectors = list(self.header.difat_entries)
        curr_difat = self.header.first_difat_sector

        while curr_difat not in (FREESECT, ENDOFCHAIN) and len(fat_sectors) < self.header.num_fat_sectors:
            sec_data = self._read_sector(curr_difat)
            entries_per_sector = (self.header.sector_size // 4) - 1
            for i in range(entries_per_sector):
                fat_sec = struct.unpack("<I", sec_data[i * 4 : (i + 1) * 4])[0]
                if fat_sec not in (FREESECT, ENDOFCHAIN):
                    fat_sectors.append(fat_sec)
            curr_difat = struct.unpack("<I", sec_data[-4:])[0]

        fat: List[int] = []
        for fat_sec in fat_sectors:
            sec_data = self._read_sector(fat_sec)
            num_entries = len(sec_data) // 4
            for i in range(num_entries):
                val = struct.unpack("<I", sec_data[i * 4 : (i + 1) * 4])[0]
                fat.append(val)

        return fat

    def _get_sector_chain(self, start_sector: int) -> List[int]:
        chain = []
        curr = start_sector
        seen = set()

        while curr not in (FREESECT, ENDOFCHAIN) and curr < len(self.fat):
            if curr in seen:
                raise CFBError("Cycle detected in FAT sector chain.")
            seen.add(curr)
            chain.append(curr)
            curr = self.fat[curr]

        return chain

    def _parse_directory_entries(self) -> List[CFBDirEntry]:
        dir_sectors = self._get_sector_chain(self.header.first_dir_sector)
        dir_data = b"".join(self._read_sector(s) for s in dir_sectors)
        entries: List[CFBDirEntry] = []

        num_entries = len(dir_data) // 128
        for entry_id in range(num_entries):
            raw = dir_data[entry_id * 128 : (entry_id + 1) * 128]
            name_raw = raw[:64]
            name_len = struct.unpack("<H", raw[64:66])[0]
            if name_len > 0:
                name_bytes = name_raw[: max(0, name_len - 2)]
                try:
                    name = name_bytes.decode("utf-16le")
                except Exception:
                    name = name_bytes.decode("latin1", errors="ignore")
            else:
                name = ""

            entry_type = raw[66]
            color_flag = raw[67]
            left_id = struct.unpack("<I", raw[68:72])[0]
            right_id = struct.unpack("<I", raw[72:76])[0]
            child_id = struct.unpack("<I", raw[76:80])[0]
            clsid = raw[80:96]
            state_flags = struct.unpack("<I", raw[96:100])[0]
            created = struct.unpack("<Q", raw[100:108])[0]
            modified = struct.unpack("<Q", raw[108:116])[0]
            start_sec = struct.unpack("<I", raw[116:120])[0]
            stream_size = struct.unpack("<Q", raw[120:128])[0]

            entries.append(
                CFBDirEntry(
                    entry_id=entry_id,
                    name=name,
                    entry_type=entry_type,
                    color_flag=color_flag,
                    left_sibling_id=left_id if left_id != 0xFFFFFFFF else -1,
                    right_sibling_id=right_id if right_id != 0xFFFFFFFF else -1,
                    child_id=child_id if child_id != 0xFFFFFFFF else -1,
                    clsid=clsid,
                    state_flags=state_flags,
                    created_time=created,
                    modified_time=modified,
                    start_sector=start_sec,
                    stream_size=stream_size,
                )
            )

        return entries

    def _build_mini_fat(self) -> List[int]:
        if self.header.first_mini_fat_sector in (FREESECT, ENDOFCHAIN):
            return []

        mini_fat_sectors = self._get_sector_chain(self.header.first_mini_fat_sector)
        mini_fat: List[int] = []
        for sec in mini_fat_sectors:
            sec_data = self._read_sector(sec)
            for i in range(len(sec_data) // 4):
                val = struct.unpack("<I", sec_data[i * 4 : (i + 1) * 4])[0]
                mini_fat.append(val)

        return mini_fat

    def get_mini_stream_data(self) -> bytes:
        """Root entry (id=0) owns the mini stream container."""
        if not self.dir_entries:
            return b""
        root = self.dir_entries[0]
        if root.start_sector in (FREESECT, ENDOFCHAIN):
            return b""
        chain = self._get_sector_chain(root.start_sector)
        raw_data = b"".join(self._read_sector(s) for s in chain)
        return raw_data[: root.stream_size]

    def read_stream(self, entry: CFBDirEntry) -> bytes:
        """Read full stream contents for a directory entry."""
        if not entry.is_stream or entry.stream_size == 0:
            return b""

        if entry.stream_size < self.header.mini_stream_cutoff:
            mini_stream = self.get_mini_stream_data()
            mini_size = self.header.mini_sector_size
            curr = entry.start_sector
            parts = []
            seen = set()
            while curr not in (FREESECT, ENDOFCHAIN) and curr < len(self.mini_fat):
                if curr in seen:
                    raise CFBError("Cycle in Mini-FAT chain.")
                seen.add(curr)
                offset = curr * mini_size
                parts.append(mini_stream[offset : offset + mini_size])
                curr = self.mini_fat[curr]
            return b"".join(parts)[: entry.stream_size]
        else:
            chain = self._get_sector_chain(entry.start_sector)
            raw = b"".join(self._read_sector(s) for s in chain)
            return raw[: entry.stream_size]

    def list_streams(self) -> List[Tuple[str, int, int]]:
        """Return list of (stream_path_name, entry_id, stream_size)."""
        result = []
        for entry in self.dir_entries:
            if entry.is_stream and entry.name:
                result.append((entry.name, entry.entry_id, entry.stream_size))
        return result
