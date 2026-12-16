"""
Windows Recycle Bin ($I Metadata) & Volume Shadow Copies (VSS) Parsers
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)

Parses $Ixxxxxx metadata files in $Recycle.Bin to recover original deleted paths,
file sizes, and deletion timestamps, and enumerates Volume Shadow Copies (VSS).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from .base import BaseParser, NormalizedEvent
from .mft_parser import filetime_to_iso


@dataclass(frozen=True)
class RecycleBinEntry:
    """Parsed Windows $Recycle.Bin $I metadata record."""
    version: int
    original_file_size: int
    deleted_timestamp_utc: Optional[str]
    original_path: str
    sid: Optional[str] = None
    i_file_name: Optional[str] = None


class RecycleBinParser(BaseParser):
    """Pure-Python parser for Windows $Recycle.Bin $I metadata files (v1 & v2)."""

    @property
    def parser_name(self) -> str:
        return "WINDOWS_RECYCLE_BIN_PARSER"

    def parse_buffer(
        self,
        data: bytes,
        sid: Optional[str] = None,
        i_file_name: Optional[str] = None,
    ) -> Optional[RecycleBinEntry]:
        """Parses a raw $I metadata file (v1: Vista/Win7, v2: Win10/11)."""
        if len(data) < 28:
            return None

        version = struct.unpack_from("<Q", data, 0)[0]
        file_size = struct.unpack_from("<Q", data, 8)[0]
        del_ft = struct.unpack_from("<Q", data, 16)[0]
        deleted_iso = filetime_to_iso(del_ft)

        if version == 1:
            # Vista / Win7: fixed 520-byte UTF-16LE path starting at offset 24
            raw_path = data[24:544]
            orig_path = raw_path.decode("utf-16le", errors="replace").split("\x00", 1)[0]
        elif version == 2:
            # Win10 / Win11: 4-byte character count at offset 24, UTF-16LE path at offset 28
            char_count = struct.unpack_from("<I", data, 24)[0]
            byte_len = min(char_count * 2, len(data) - 28)
            raw_path = data[28:28 + byte_len]
            orig_path = raw_path.decode("utf-16le", errors="replace").rstrip("\x00")
        else:
            return None

        return RecycleBinEntry(
            version=version,
            original_file_size=file_size,
            deleted_timestamp_utc=deleted_iso,
            original_path=orig_path,
            sid=sid,
            i_file_name=i_file_name,
        )

    def to_normalized_events(self, entries: List[RecycleBinEntry]) -> List[NormalizedEvent]:
        events: List[NormalizedEvent] = []
        for entry in entries:
            events.append(
                NormalizedEvent(
                    timestamp_utc=entry.deleted_timestamp_utc or "",
                    source_artifact="$Recycle.Bin",
                    event_type="FILE_RECYCLED",
                    description=f"Recycled {entry.original_path} ({entry.original_file_size} bytes)",
                    file_path=entry.original_path,
                    suspicion_score=20.0,
                    metadata={
                        "version": entry.version,
                        "original_file_size": entry.original_file_size,
                        "sid": entry.sid,
                        "i_file_name": entry.i_file_name,
                    },
                )
            )
        return events


@dataclass(frozen=True)
class VSSSnapshot:
    """Represents an enumerated Windows Volume Shadow Copy (VSS) snapshot."""
    shadow_id: str
    volume_offset_bytes: int
    created_utc: Optional[str] = None
    store_size_bytes: int = 0
    origin_machine: Optional[str] = None


class VSSParser(BaseParser):
    """Enumerates and normalizes Windows Volume Shadow Copy (VSS) snapshots."""

    @property
    def parser_name(self) -> str:
        return "WINDOWS_VSS_PARSER"

    def parse_records(self, raw_snapshots: List[Dict[str, Any]]) -> List[VSSSnapshot]:
        """Normalizes discovered VSS catalog entries into typed VSSSnapshot objects."""
        snapshots: List[VSSSnapshot] = []
        for rec in raw_snapshots:
            snapshots.append(
                VSSSnapshot(
                    shadow_id=str(rec.get("shadow_id") or rec.get("id") or ""),
                    volume_offset_bytes=int(rec.get("volume_offset_bytes") or 0),
                    created_utc=rec.get("created_utc") or rec.get("timestamp_utc"),
                    store_size_bytes=int(rec.get("store_size_bytes") or 0),
                    origin_machine=rec.get("origin_machine"),
                )
            )
        return snapshots

    def to_normalized_events(self, snapshots: List[VSSSnapshot]) -> List[NormalizedEvent]:
        events: List[NormalizedEvent] = []
        for snap in snapshots:
            events.append(
                NormalizedEvent(
                    timestamp_utc=snap.created_utc or "",
                    source_artifact="VSS",
                    event_type="VSS_SNAPSHOT_AVAILABLE",
                    description=f"Shadow Copy {snap.shadow_id} at offset {snap.volume_offset_bytes} ({snap.store_size_bytes} bytes)",
                    file_path=None,
                    suspicion_score=0.0,
                    metadata={
                        "shadow_id": snap.shadow_id,
                        "volume_offset_bytes": snap.volume_offset_bytes,
                        "store_size_bytes": snap.store_size_bytes,
                        "origin_machine": snap.origin_machine,
                    },
                )
            )
        return events
