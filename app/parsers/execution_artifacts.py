"""
Windows Registry Shimcache (AppCompatCache) & Amcache.hve Parsers
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)

Proves program execution even after binaries have been deleted from disk.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from .base import BaseParser, NormalizedEvent
from .mft_parser import filetime_to_iso

SHIMCACHE_WIN10_SIGNATURE = b"10ts"


@dataclass(frozen=True)
class ShimcacheEntry:
    """Parsed Windows 10/11 AppCompatCache (Shimcache) entry."""
    cache_order: int
    file_path: str
    last_modified_utc: Optional[str]
    data_size: int = 0


@dataclass(frozen=True)
class AmcacheEntry:
    """Parsed Windows Amcache.hve InventoryApplicationFile / File entry."""
    file_path: str
    sha1: Optional[str] = None
    file_size: int = 0
    publisher: Optional[str] = None
    product_name: Optional[str] = None
    timestamp_utc: Optional[str] = None


class ShimcacheParser(BaseParser):
    """Pure-Python parser for Windows 10/11 AppCompatCache (10ts) binary blobs."""

    @property
    def parser_name(self) -> str:
        return "WINDOWS_SHIMCACHE_PARSER"

    def parse_buffer(self, data: bytes) -> List[ShimcacheEntry]:
        """Parses Windows 10/11 AppCompatCache binary data."""
        if len(data) < 52:
            return []

        header_size = struct.unpack_from("<I", data, 0)[0]
        offset = header_size if 48 <= header_size < len(data) else 48

        # Locate first '10ts' signature if offset doesn't align directly
        if data[offset:offset + 4] != SHIMCACHE_WIN10_SIGNATURE:
            idx = data.find(SHIMCACHE_WIN10_SIGNATURE)
            if idx == -1:
                return []
            offset = idx

        entries: List[ShimcacheEntry] = []
        order = 0
        total = len(data)

        while offset + 14 <= total:
            if data[offset:offset + 4] != SHIMCACHE_WIN10_SIGNATURE:
                break
            entry_data_len = struct.unpack_from("<I", data, offset + 8)[0]
            path_len = struct.unpack_from("<H", data, offset + 12)[0]
            path_start = offset + 14
            path_end = path_start + path_len
            if path_end + 12 > total:
                break

            file_path = data[path_start:path_end].decode("utf-16le", errors="replace").rstrip("\x00")
            last_mod_ft = struct.unpack_from("<Q", data, path_end)[0]
            blob_size = struct.unpack_from("<I", data, path_end + 8)[0]

            entries.append(
                ShimcacheEntry(
                    cache_order=order,
                    file_path=file_path,
                    last_modified_utc=filetime_to_iso(last_mod_ft),
                    data_size=blob_size,
                )
            )
            order += 1
            next_offset = offset + 12 + entry_data_len
            if next_offset <= offset:
                break
            offset = next_offset

        return entries

    def to_normalized_events(self, entries: List[ShimcacheEntry]) -> List[NormalizedEvent]:
        events: List[NormalizedEvent] = []
        for entry in entries:
            if entry.last_modified_utc:
                events.append(
                    NormalizedEvent(
                        timestamp_utc=entry.last_modified_utc,
                        source_artifact="Shimcache",
                        event_type="SHIMCACHE_ENTRY",
                        description=f"AppCompatCache #{entry.cache_order}: {entry.file_path}",
                        file_path=entry.file_path,
                        suspicion_score=0.0,
                        metadata={"cache_order": entry.cache_order, "data_size": entry.data_size},
                    )
                )
        return events


class AmcacheParser(BaseParser):
    """Normalizes Amcache.hve InventoryApplicationFile records."""

    @property
    def parser_name(self) -> str:
        return "WINDOWS_AMCACHE_PARSER"

    def parse_records(self, raw_records: List[Dict[str, Any]]) -> List[AmcacheEntry]:
        """Converts extracted Amcache registry key dictionaries into typed AmcacheEntry objects."""
        entries: List[AmcacheEntry] = []
        for rec in raw_records:
            sha1_raw = str(rec.get("FileId") or rec.get("sha1") or "").strip().lower()
            if sha1_raw.startswith("0000") and len(sha1_raw) == 44:
                sha1_raw = sha1_raw[4:]
            entries.append(
                AmcacheEntry(
                    file_path=str(rec.get("LowerCaseLongPath") or rec.get("file_path") or ""),
                    sha1=sha1_raw or None,
                    file_size=int(rec.get("Size") or rec.get("file_size") or 0),
                    publisher=rec.get("Publisher") or rec.get("publisher"),
                    product_name=rec.get("Name") or rec.get("product_name"),
                    timestamp_utc=rec.get("LinkDate") or rec.get("timestamp_utc"),
                )
            )
        return entries

    def to_normalized_events(self, entries: List[AmcacheEntry]) -> List[NormalizedEvent]:
        events: List[NormalizedEvent] = []
        for entry in entries:
            events.append(
                NormalizedEvent(
                    timestamp_utc=entry.timestamp_utc or "",
                    source_artifact="Amcache",
                    event_type="AMCACHE_PROGRAM_RECORD",
                    description=f"Amcache: {entry.file_path} (SHA1: {entry.sha1 or 'N/A'})",
                    file_path=entry.file_path,
                    suspicion_score=0.0,
                    metadata={
                        "sha1": entry.sha1,
                        "file_size": entry.file_size,
                        "publisher": entry.publisher,
                        "product_name": entry.product_name,
                    },
                )
            )
        return events
