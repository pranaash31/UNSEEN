"""
Windows Shellbags, LNK (Shell Link) & Jump Lists Parsers
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)

Reconstructs user folder browsing history (including USB drives and network shares)
and recently opened files.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from .base import BaseParser, NormalizedEvent
from .mft_parser import filetime_to_iso

LNK_HEADER_SIZE = 0x4C
LNK_CLSID = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"


@dataclass(frozen=True)
class LNKEntry:
    """Parsed Windows .lnk (Shell Link) artifact."""
    target_path: str
    file_size: int
    created_utc: Optional[str] = None
    accessed_utc: Optional[str] = None
    modified_utc: Optional[str] = None
    is_network_share: bool = False
    is_removable_usb: bool = False


class LNKParser(BaseParser):
    """Pure-Python parser for Windows .lnk (Shell Link) binary files."""

    @property
    def parser_name(self) -> str:
        return "WINDOWS_LNK_PARSER"

    def parse_buffer(self, data: bytes) -> Optional[LNKEntry]:
        """Parses a raw .lnk Shell Link binary buffer."""
        if len(data) < LNK_HEADER_SIZE:
            return None

        hdr_size = struct.unpack_from("<I", data, 0)[0]
        if hdr_size != LNK_HEADER_SIZE or data[4:20] != LNK_CLSID:
            return None

        link_flags = struct.unpack_from("<I", data, 20)[0]
        c_ft, a_ft, w_ft = struct.unpack_from("<QQQ", data, 28)
        file_size = struct.unpack_from("<I", data, 52)[0]

        offset = LNK_HEADER_SIZE

        # Skip LinkTargetIDList if HasLinkTargetIDList (bit 0)
        if (link_flags & 0x01) and offset + 2 <= len(data):
            id_list_size = struct.unpack_from("<H", data, offset)[0]
            offset += 2 + id_list_size

        target_path = ""
        is_network = False
        is_usb = False

        # Parse LinkInfo if HasLinkInfo (bit 1)
        if (link_flags & 0x02) and offset + 28 <= len(data):
            info_size = struct.unpack_from("<I", data, offset)[0]
            info_flags = struct.unpack_from("<I", data, offset + 8)[0]
            vol_id_off = struct.unpack_from("<I", data, offset + 12)[0]
            local_base_off = struct.unpack_from("<I", data, offset + 16)[0]
            net_rel_off = struct.unpack_from("<I", data, offset + 20)[0]

            if (info_flags & 0x01) and local_base_off > 0 and offset + local_base_off < len(data):
                raw_local = data[offset + local_base_off:offset + info_size]
                target_path = raw_local.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                if vol_id_off > 0 and offset + vol_id_off + 4 <= len(data):
                    drive_type = struct.unpack_from("<I", data, offset + vol_id_off + 4)[0]
                    if drive_type == 2:  # DRIVE_REMOVABLE
                        is_usb = True
            elif (info_flags & 0x02) and net_rel_off > 0 and offset + net_rel_off + 20 <= len(data):
                is_network = True
                net_name_off = struct.unpack_from("<I", data, offset + net_rel_off + 8)[0]
                if offset + net_rel_off + net_name_off < len(data):
                    raw_net = data[offset + net_rel_off + net_name_off:offset + info_size]
                    target_path = raw_net.split(b"\x00", 1)[0].decode("utf-8", errors="replace")

        return LNKEntry(
            target_path=target_path or "<Unknown Target>",
            file_size=file_size,
            created_utc=filetime_to_iso(c_ft),
            accessed_utc=filetime_to_iso(a_ft),
            modified_utc=filetime_to_iso(w_ft),
            is_network_share=is_network,
            is_removable_usb=is_usb,
        )

    def to_normalized_events(self, entries: List[LNKEntry]) -> List[NormalizedEvent]:
        events: List[NormalizedEvent] = []
        for entry in entries:
            ts = entry.accessed_utc or entry.modified_utc or entry.created_utc or ""
            if ts:
                events.append(
                    NormalizedEvent(
                        timestamp_utc=ts,
                        source_artifact="LNK",
                        event_type="RECENT_FILE_ACCESSED",
                        description=f"LNK Target: {entry.target_path} ({entry.file_size} bytes)",
                        file_path=entry.target_path,
                        suspicion_score=15.0 if (entry.is_network_share or entry.is_removable_usb) else 0.0,
                        metadata={
                            "is_network_share": entry.is_network_share,
                            "is_removable_usb": entry.is_removable_usb,
                            "file_size": entry.file_size,
                        },
                    )
                )
        return events


@dataclass(frozen=True)
class ShellbagEntry:
    """Parsed Windows Registry Shellbag (BagMRU) folder browsing entry."""
    folder_path: str
    slot: str
    last_interacted_utc: Optional[str] = None
    source_type: str = "Local"  # "Local" | "USB" | "Network"


class ShellbagParser(BaseParser):
    """Normalizes Registry BagMRU Shellbag records into folder browsing history."""

    @property
    def parser_name(self) -> str:
        return "WINDOWS_SHELLBAG_PARSER"

    def parse_records(self, raw_records: List[Dict[str, Any]]) -> List[ShellbagEntry]:
        entries: List[ShellbagEntry] = []
        for rec in raw_records:
            path = str(rec.get("folder_path") or rec.get("path") or "")
            src_type = str(rec.get("source_type") or ("Network" if path.startswith("\\\\") else "Local"))
            entries.append(
                ShellbagEntry(
                    folder_path=path,
                    slot=str(rec.get("slot") or "0"),
                    last_interacted_utc=rec.get("last_interacted_utc") or rec.get("timestamp_utc"),
                    source_type=src_type,
                )
            )
        return entries

    def to_normalized_events(self, entries: List[ShellbagEntry]) -> List[NormalizedEvent]:
        events: List[NormalizedEvent] = []
        for entry in entries:
            events.append(
                NormalizedEvent(
                    timestamp_utc=entry.last_interacted_utc or "",
                    source_artifact="Shellbags",
                    event_type="FOLDER_BROWSED",
                    description=f"Browsed [{entry.source_type}] {entry.folder_path}",
                    file_path=entry.folder_path,
                    suspicion_score=15.0 if entry.source_type in ("USB", "Network") else 0.0,
                    metadata={"slot": entry.slot, "source_type": entry.source_type},
                )
            )
        return events


@dataclass(frozen=True)
class JumpListEntry:
    """Parsed Windows Jump List (.automaticDestinations-ms / .customDestinations-ms) entry."""
    app_id: str
    target_path: str
    access_count: int = 1
    last_accessed_utc: Optional[str] = None


class JumpListParser(BaseParser):
    """Normalizes Windows Jump List DestList & embedded LNK streams."""

    @property
    def parser_name(self) -> str:
        return "WINDOWS_JUMPLIST_PARSER"

    def parse_records(self, raw_records: List[Dict[str, Any]]) -> List[JumpListEntry]:
        entries: List[JumpListEntry] = []
        for rec in raw_records:
            entries.append(
                JumpListEntry(
                    app_id=str(rec.get("app_id") or "unknown"),
                    target_path=str(rec.get("target_path") or ""),
                    access_count=int(rec.get("access_count") or 1),
                    last_accessed_utc=rec.get("last_accessed_utc") or rec.get("timestamp_utc"),
                )
            )
        return entries

    def to_normalized_events(self, entries: List[JumpListEntry]) -> List[NormalizedEvent]:
        events: List[NormalizedEvent] = []
        for entry in entries:
            events.append(
                NormalizedEvent(
                    timestamp_utc=entry.last_accessed_utc or "",
                    source_artifact="JumpLists",
                    event_type="JUMPLIST_RECENT_FILE",
                    description=f"JumpList ({entry.app_id}): {entry.target_path} (Count: {entry.access_count})",
                    file_path=entry.target_path,
                    suspicion_score=0.0,
                    metadata={"app_id": entry.app_id, "access_count": entry.access_count},
                )
            )
        return events
