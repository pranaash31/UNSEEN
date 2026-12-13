"""
Master File Table ($MFT) Parser & Timestomping Detector
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)

Parses raw 1024-byte NTFS $MFT records to extract:
- Full file paths, file sizes, allocated vs. deleted status
- MACB timestamps from both $STANDARD_INFORMATION (0x10) and $FILE_NAME (0x30)
- Automated timestomping detection (comparing $STANDARD_INFORMATION vs $FILE_NAME)
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from .base import BaseParser, NormalizedEvent

MFT_RECORD_SIZE = 1024
MFT_SIGNATURE = b"FILE"
ATTR_STANDARD_INFORMATION = 0x10
ATTR_FILE_NAME = 0x30
ATTR_DATA = 0x80
ATTR_END_MARKER = 0xFFFFFFFF

FILE_RECORD_FLAG_IN_USE = 0x0001
FILE_RECORD_FLAG_DIRECTORY = 0x0002

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def filetime_to_datetime(filetime: int) -> Optional[datetime]:
    """Converts a 64-bit Windows NTFS FILETIME (100ns intervals since 1601-01-01) to UTC datetime."""
    if filetime <= 0 or filetime > 0x7FFFFFFFFFFFFFFF:
        return None
    try:
        return _FILETIME_EPOCH + timedelta(microseconds=filetime // 10)
    except OverflowError:
        return None


def filetime_to_iso(filetime: int) -> Optional[str]:
    """Converts Windows NTFS FILETIME to ISO-8601 UTC string."""
    dt = filetime_to_datetime(filetime)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if dt else None


@dataclass(frozen=True)
class MACBTimestamps:
    """MACB (Modified, Accessed, Created, Entry Modified / MFT Changed) timestamps."""
    created: Optional[str] = None         # B (Birth / Created)
    modified: Optional[str] = None        # M (Data Modified)
    mft_modified: Optional[str] = None    # C (MFT Entry Modified)
    accessed: Optional[str] = None        # A (Last Accessed)


@dataclass(frozen=True)
class TimestompAlert:
    """Indicates potential anti-forensic timestomping between $SI and $FN."""
    record_number: int
    file_name: str
    reason: str
    si_created: Optional[str]
    fn_created: Optional[str]
    delta_seconds: float


@dataclass
class MFTEntry:
    """Parsed NTFS $MFT record."""
    record_number: int
    file_name: str
    parent_record_number: int
    full_path: str
    file_size: int
    is_allocated: bool
    is_directory: bool
    si_timestamps: Optional[MACBTimestamps] = None
    fn_timestamps: Optional[MACBTimestamps] = None
    timestomp_alert: Optional[TimestompAlert] = None


class MFTParser(BaseParser):
    """
    Pure-Python NTFS $MFT parser with automated anti-forensic timestomp detection.
    """

    @property
    def parser_name(self) -> str:
        return "NTFS_MFT_PARSER"

    def parse_record(self, record: bytes, record_number: int) -> Optional[MFTEntry]:
        """Parses a single 1024-byte $MFT record."""
        if len(record) < 48 or record[:4] != MFT_SIGNATURE:
            return None

        attrs_offset = struct.unpack_from("<H", record, 20)[0]
        flags = struct.unpack_from("<H", record, 22)[0]
        is_allocated = bool(flags & FILE_RECORD_FLAG_IN_USE)
        is_directory = bool(flags & FILE_RECORD_FLAG_DIRECTORY)

        si_ts: Optional[MACBTimestamps] = None
        fn_ts: Optional[MACBTimestamps] = None
        file_name = ""
        parent_ref = 0
        file_size = 0

        offset = attrs_offset
        while offset + 8 <= len(record):
            attr_type = struct.unpack_from("<I", record, offset)[0]
            if attr_type == ATTR_END_MARKER:
                break
            attr_len = struct.unpack_from("<I", record, offset + 4)[0]
            if attr_len < 16 or offset + attr_len > len(record):
                break

            non_resident = record[offset + 8]
            if non_resident == 0 and offset + 24 <= len(record):
                content_len = struct.unpack_from("<I", record, offset + 16)[0]
                content_off = struct.unpack_from("<H", record, offset + 20)[0]
                c_start = offset + content_off
                c_end = c_start + content_len

                if c_end <= offset + attr_len:
                    content = record[c_start:c_end]

                    if attr_type == ATTR_STANDARD_INFORMATION and len(content) >= 32:
                        c_ft, m_ft, mft_ft, a_ft = struct.unpack_from("<QQQQ", content, 0)
                        si_ts = MACBTimestamps(
                            created=filetime_to_iso(c_ft),
                            modified=filetime_to_iso(m_ft),
                            mft_modified=filetime_to_iso(mft_ft),
                            accessed=filetime_to_iso(a_ft),
                        )

                    elif attr_type == ATTR_FILE_NAME and len(content) >= 66:
                        parent_raw = struct.unpack_from("<Q", content, 0)[0]
                        parent_ref = parent_raw & 0x0000FFFFFFFFFFFF
                        c_ft, m_ft, mft_ft, a_ft = struct.unpack_from("<QQQQ", content, 8)
                        real_size = struct.unpack_from("<Q", content, 48)[0]
                        name_len = content[64]
                        name_bytes = content[66:66 + name_len * 2]
                        parsed_name = name_bytes.decode("utf-16le", errors="replace")
                        if not file_name or len(parsed_name) >= len(file_name):
                            file_name = parsed_name
                            fn_ts = MACBTimestamps(
                                created=filetime_to_iso(c_ft),
                                modified=filetime_to_iso(m_ft),
                                mft_modified=filetime_to_iso(mft_ft),
                                accessed=filetime_to_iso(a_ft),
                            )
                            if real_size > 0:
                                file_size = real_size

                    elif attr_type == ATTR_DATA and len(content) > 0:
                        file_size = max(file_size, len(content))
            elif non_resident == 1 and attr_type == ATTR_DATA and offset + 56 <= len(record):
                real_size = struct.unpack_from("<Q", record, offset + 48)[0]
                file_size = max(file_size, real_size)

            offset += attr_len

        if not file_name:
            file_name = f"<Record_{record_number}>"

        alert = self._detect_timestomp(record_number, file_name, si_ts, fn_ts)

        return MFTEntry(
            record_number=record_number,
            file_name=file_name,
            parent_record_number=parent_ref,
            full_path=file_name,
            file_size=file_size,
            is_allocated=is_allocated,
            is_directory=is_directory,
            si_timestamps=si_ts,
            fn_timestamps=fn_ts,
            timestomp_alert=alert,
        )

    def _detect_timestomp(
        self,
        record_number: int,
        file_name: str,
        si_ts: Optional[MACBTimestamps],
        fn_ts: Optional[MACBTimestamps],
    ) -> Optional[TimestompAlert]:
        """
        Compares $STANDARD_INFORMATION vs $FILE_NAME creation timestamps.
        If $SI.Created is earlier than $FN.Created by >2 seconds, flags timestomping.
        """
        if not si_ts or not fn_ts or not si_ts.created or not fn_ts.created:
            return None
        si_dt = datetime.fromisoformat(si_ts.created.replace("Z", "+00:00"))
        fn_dt = datetime.fromisoformat(fn_ts.created.replace("Z", "+00:00"))
        delta = (fn_dt - si_dt).total_seconds()
        if delta > 2.0:
            return TimestompAlert(
                record_number=record_number,
                file_name=file_name,
                reason=f"$STANDARD_INFORMATION Created precedes $FILE_NAME Created by {delta:.1f}s",
                si_created=si_ts.created,
                fn_created=fn_ts.created,
                delta_seconds=delta,
            )
        return None

    def parse_buffer(self, data: bytes) -> List[MFTEntry]:
        """Parses a raw $MFT byte buffer and reconstructs full directory paths."""
        entries: List[MFTEntry] = []
        by_record: Dict[int, MFTEntry] = {}

        total_records = len(data) // MFT_RECORD_SIZE
        for idx in range(total_records):
            rec = data[idx * MFT_RECORD_SIZE:(idx + 1) * MFT_RECORD_SIZE]
            entry = self.parse_record(rec, idx)
            if entry is not None:
                entries.append(entry)
                by_record[idx] = entry

        # Reconstruct full paths
        for entry in entries:
            parts = [entry.file_name]
            curr_parent = entry.parent_record_number
            visited = {entry.record_number}
            while curr_parent in by_record and curr_parent not in visited and curr_parent != 5:
                visited.add(curr_parent)
                parent_entry = by_record[curr_parent]
                parts.append(parent_entry.file_name)
                curr_parent = parent_entry.parent_record_number
            entry.full_path = "\\" + "\\".join(reversed(parts))

        return entries

    def to_normalized_events(self, entries: List[MFTEntry]) -> List[NormalizedEvent]:
        """Converts parsed $MFT entries into chronological NormalizedEvent records."""
        events: List[NormalizedEvent] = []
        for entry in entries:
            ts_source = entry.si_timestamps or entry.fn_timestamps
            if ts_source and ts_source.created:
                status_tag = "ALLOCATED" if entry.is_allocated else "DELETED"
                events.append(
                    NormalizedEvent(
                        timestamp_utc=ts_source.created,
                        source_artifact="$MFT",
                        event_type="FILE_CREATED" if entry.is_allocated else "DELETED_FILE_ENTRY",
                        description=f"[{status_tag}] {entry.full_path} ({entry.file_size} bytes)",
                        file_path=entry.full_path,
                        suspicion_score=20.0 if not entry.is_allocated else 0.0,
                        metadata={
                            "record_number": entry.record_number,
                            "is_allocated": entry.is_allocated,
                            "file_size": entry.file_size,
                        },
                    )
                )

            if entry.timestomp_alert:
                events.append(
                    NormalizedEvent(
                        timestamp_utc=entry.timestomp_alert.fn_created or "",
                        source_artifact="$MFT",
                        event_type="TIMESTOMP_DETECTED",
                        description=f"Anti-forensic timestomping on {entry.full_path}: {entry.timestomp_alert.reason}",
                        file_path=entry.full_path,
                        suspicion_score=85.0,
                        metadata={
                            "record_number": entry.record_number,
                            "si_created": entry.timestomp_alert.si_created,
                            "fn_created": entry.timestomp_alert.fn_created,
                            "delta_seconds": entry.timestomp_alert.delta_seconds,
                        },
                    )
                )
        return events
