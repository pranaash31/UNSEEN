"""
NTFS $UsnJrnl ($J) Change Journal Parser
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)

Parses USN_RECORD_V2 structures from the NTFS $UsnJrnl:$J stream to reconstruct
file creation, deletion, renaming, and data modification events.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, List

from .base import BaseParser, NormalizedEvent
from .mft_parser import filetime_to_iso

USN_REASON_FLAGS: Dict[int, str] = {
    0x00000001: "DATA_OVERWRITE",
    0x00000002: "DATA_EXTEND",
    0x00000004: "DATA_TRUNCATION",
    0x00000100: "FILE_CREATE",
    0x00000200: "FILE_DELETE",
    0x00001000: "RENAME_OLD_NAME",
    0x00002000: "RENAME_NEW_NAME",
    0x80000000: "CLOSE",
}


def decode_usn_reasons(reason_mask: int) -> List[str]:
    """Decodes a 32-bit USN reason bitmask into human-readable flags."""
    return [name for bit, name in USN_REASON_FLAGS.items() if reason_mask & bit]


@dataclass(frozen=True)
class USNRecord:
    """Parsed NTFS USN_RECORD_V2 entry."""
    usn: int
    timestamp_utc: str
    file_reference: int
    parent_reference: int
    reasons: List[str]
    file_name: str


class UsnJrnlParser(BaseParser):
    """Pure-Python parser for NTFS $UsnJrnl:$J (USN_RECORD_V2)."""

    @property
    def parser_name(self) -> str:
        return "NTFS_USNJRNL_PARSER"

    def parse_buffer(self, data: bytes) -> List[USNRecord]:
        """Scans a $UsnJrnl:$J buffer, skipping leading zero-padded sparse regions."""
        records: List[USNRecord] = []
        offset = 0
        total = len(data)

        while offset + 60 <= total:
            record_len = struct.unpack_from("<I", data, offset)[0]
            if record_len == 0:
                offset += 8
                continue
            if record_len < 60 or offset + record_len > total:
                break

            major_ver, minor_ver = struct.unpack_from("<HH", data, offset + 4)
            if major_ver != 2:
                offset += record_len
                continue

            file_ref = struct.unpack_from("<Q", data, offset + 8)[0] & 0x0000FFFFFFFFFFFF
            parent_ref = struct.unpack_from("<Q", data, offset + 16)[0] & 0x0000FFFFFFFFFFFF
            usn = struct.unpack_from("<Q", data, offset + 24)[0]
            ts_raw = struct.unpack_from("<Q", data, offset + 32)[0]
            reason_mask = struct.unpack_from("<I", data, offset + 40)[0]
            name_len = struct.unpack_from("<H", data, offset + 56)[0]
            name_off = struct.unpack_from("<H", data, offset + 58)[0]

            name_start = offset + name_off
            name_end = min(name_start + name_len, offset + record_len)
            file_name = data[name_start:name_end].decode("utf-16le", errors="replace")

            ts_iso = filetime_to_iso(ts_raw) or ""
            reasons = decode_usn_reasons(reason_mask)

            records.append(
                USNRecord(
                    usn=usn,
                    timestamp_utc=ts_iso,
                    file_reference=file_ref,
                    parent_reference=parent_ref,
                    reasons=reasons,
                    file_name=file_name,
                )
            )
            offset += record_len

        return records

    def to_normalized_events(self, records: List[USNRecord]) -> List[NormalizedEvent]:
        """Converts USN_RECORD_V2 entries into chronological NormalizedEvent records."""
        events: List[NormalizedEvent] = []
        for rec in records:
            reason_str = "|".join(rec.reasons) if rec.reasons else "UNKNOWN"
            is_delete = "FILE_DELETE" in rec.reasons
            events.append(
                NormalizedEvent(
                    timestamp_utc=rec.timestamp_utc,
                    source_artifact="$UsnJrnl",
                    event_type=f"USN_{reason_str}",
                    description=f"USN #{rec.usn}: {rec.file_name} [{reason_str}]",
                    file_path=rec.file_name,
                    suspicion_score=25.0 if is_delete else 0.0,
                    metadata={
                        "usn": rec.usn,
                        "file_reference": rec.file_reference,
                        "parent_reference": rec.parent_reference,
                        "reasons": rec.reasons,
                    },
                )
            )
        return events
