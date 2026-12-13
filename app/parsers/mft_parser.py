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
