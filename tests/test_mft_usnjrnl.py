"""
Unit Tests for NTFS $MFT & $UsnJrnl Parsers
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)
"""

import struct
from datetime import datetime, timezone

import pytest

from app.parsers.mft_parser import (
    ATTR_END_MARKER,
    ATTR_FILE_NAME,
    ATTR_STANDARD_INFORMATION,
    MFT_RECORD_SIZE,
    MFTParser,
)
from app.parsers.usnjrnl_parser import UsnJrnlParser


def _dt_to_filetime(dt: datetime) -> int:
    epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    return int((dt - epoch).total_seconds() * 10_000_000)


def _build_synthetic_mft_record(
    file_name: str,
    parent_record: int,
    si_created: datetime,
    fn_created: datetime,
    file_size: int = 4096,
    in_use: bool = True,
) -> bytearray:
    rec = bytearray(MFT_RECORD_SIZE)
    rec[0:4] = b"FILE"
    attrs_offset = 48
    flags = 0x0001 if in_use else 0x0000
    struct.pack_into("<H", rec, 20, attrs_offset)
    struct.pack_into("<H", rec, 22, flags)

    pos = attrs_offset

    # 1. $STANDARD_INFORMATION (0x10)
    si_ft = _dt_to_filetime(si_created)
    si_content = struct.pack("<QQQQ", si_ft, si_ft, si_ft, si_ft)
    si_attr_len = 24 + len(si_content)
    struct.pack_into("<II", rec, pos, ATTR_STANDARD_INFORMATION, si_attr_len)
    rec[pos + 8] = 0
    struct.pack_into("<IH", rec, pos + 16, len(si_content), 24)
    rec[pos + 24:pos + 24 + len(si_content)] = si_content
    pos += si_attr_len

    # 2. $FILE_NAME (0x30)
    fn_ft = _dt_to_filetime(fn_created)
    name_utf16 = file_name.encode("utf-16le")
    fn_header = struct.pack("<QQQQQQQBB", parent_record, fn_ft, fn_ft, fn_ft, fn_ft, 0, file_size, len(file_name), 0)
    # 66 bytes header + utf16 name
    fn_content = struct.pack("<QQQQQQQ", parent_record, fn_ft, fn_ft, fn_ft, fn_ft, 0, file_size)
    fn_content += struct.pack("<Q", 0)  # flags/reparse
    fn_content += struct.pack("<BB", len(file_name), 0)
    fn_content += name_utf16
    # Pad to 8-byte boundary
    pad = (8 - (24 + len(fn_content)) % 8) % 8
    fn_attr_len = 24 + len(fn_content) + pad
    struct.pack_into("<II", rec, pos, ATTR_FILE_NAME, fn_attr_len)
    rec[pos + 8] = 0
    struct.pack_into("<IH", rec, pos + 16, len(fn_content), 24)
    rec[pos + 24:pos + 24 + len(fn_content)] = fn_content
    pos += fn_attr_len

    # End marker
    struct.pack_into("<I", rec, pos, ATTR_END_MARKER)
    return rec


def _build_synthetic_usn_record(
    usn: int,
    file_name: str,
    reason_mask: int,
    ts: datetime,
    file_ref: int = 10,
    parent_ref: int = 5,
) -> bytes:
    name_utf16 = file_name.encode("utf-16le")
    rec_len = 60 + len(name_utf16)
    rec_len += (8 - rec_len % 8) % 8
    buf = bytearray(rec_len)
    struct.pack_into("<IHH", buf, 0, rec_len, 2, 0)
    struct.pack_into("<QQQ", buf, 8, file_ref, parent_ref, usn)
    struct.pack_into("<QI", buf, 32, _dt_to_filetime(ts), reason_mask)
    struct.pack_into("<HH", buf, 56, len(name_utf16), 60)
    buf[60:60 + len(name_utf16)] = name_utf16
    return bytes(buf)


class TestMFTAndUsnJrnlParsers:
    """Verifies $MFT MACB extraction, deleted entries, timestomp detection, and $UsnJrnl."""

    def test_mft_deleted_and_timestomp_detection(self):
        t_real = datetime(2026, 11, 10, 12, 0, 0, tzinfo=timezone.utc)
        t_stomped = datetime(2020, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

        # Record 0: normal allocated file
        r0 = _build_synthetic_mft_record("Users", 5, t_real, t_real, file_size=0, in_use=True)
        # Record 1: deleted + timestomped payload inside Users
        r1 = _build_synthetic_mft_record("payload.exe", 0, t_stomped, t_real, file_size=13370, in_use=False)

        parser = MFTParser()
        entries = parser.parse_buffer(bytes(r0 + r1))
        assert len(entries) == 2

        payload = entries[1]
        assert payload.full_path == "\\Users\\payload.exe"
        assert payload.is_allocated is False
        assert payload.file_size == 13370
        assert payload.timestomp_alert is not None
        assert payload.timestomp_alert.delta_seconds > 1000

        events = parser.to_normalized_events(entries)
        event_types = {e.event_type for e in events}
        assert "DELETED_FILE_ENTRY" in event_types
        assert "TIMESTOMP_DETECTED" in event_types

    def test_usnjrnl_parsing_and_normalization(self):
        t1 = datetime(2026, 11, 10, 12, 5, 0, tzinfo=timezone.utc)
        # Leading 16 zero bytes + 1 USN_RECORD_V2 (FILE_CREATE | CLOSE)
        j_data = b"\x00" * 16 + _build_synthetic_usn_record(
            usn=1024,
            file_name="ransom.ps1",
            reason_mask=0x00000100 | 0x80000000,
            ts=t1,
        )

        parser = UsnJrnlParser()
        records = parser.parse_buffer(j_data)
        assert len(records) == 1
        assert records[0].usn == 1024
        assert records[0].file_name == "ransom.ps1"
        assert "FILE_CREATE" in records[0].reasons
        assert "CLOSE" in records[0].reasons

        events = parser.to_normalized_events(records)
        assert len(events) == 1
        assert events[0].source_artifact == "$UsnJrnl"
