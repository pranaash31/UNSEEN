"""
Unit Tests for Recycle Bin ($I) & Volume Shadow Copies (VSS) Parsers
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)
"""

import struct
from datetime import datetime, timezone

import pytest

from app.parsers.recycle_vss_parsers import RecycleBinParser, VSSParser


def _dt_to_filetime(dt: datetime) -> int:
    epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    return int((dt - epoch).total_seconds() * 10_000_000)


class TestRecycleBinAndVSSParsers:
    """Verifies $Recycle.Bin $I v1/v2 parsing and VSS enumeration."""

    def test_recycle_bin_v2_win10_parsing(self):
        del_dt = datetime(2026, 11, 20, 15, 0, 0, tzinfo=timezone.utc)
        orig_path = "C:\\Users\\Suspect\\Desktop\\detonator.py"
        path_utf16 = orig_path.encode("utf-16le") + b"\x00\x00"
        char_count = len(orig_path) + 1

        buf = struct.pack("<QQQI", 2, 12288, _dt_to_filetime(del_dt), char_count) + path_utf16

        parser = RecycleBinParser()
        entry = parser.parse_buffer(buf, sid="S-1-5-21-1001", i_file_name="$IABCD12.py")
        assert entry is not None
        assert entry.version == 2
        assert entry.original_file_size == 12288
        assert entry.original_path == orig_path
        assert entry.sid == "S-1-5-21-1001"

        events = parser.to_normalized_events([entry])
        assert len(events) == 1
        assert events[0].event_type == "FILE_RECYCLED"
        assert events[0].suspicion_score == 20.0

    def test_recycle_bin_v1_win7_parsing(self):
        del_dt = datetime(2026, 11, 20, 16, 0, 0, tzinfo=timezone.utc)
        orig_path = "C:\\Temp\\evidence.zip"
        path_utf16 = orig_path.encode("utf-16le").ljust(520, b"\x00")
        buf = struct.pack("<QQQ", 1, 4096, _dt_to_filetime(del_dt)) + path_utf16

        parser = RecycleBinParser()
        entry = parser.parse_buffer(buf)
        assert entry is not None
        assert entry.version == 1
        assert entry.original_path == orig_path

    def test_vss_snapshot_enumeration(self):
        parser = VSSParser()
        snaps = parser.parse_records([
            {
                "shadow_id": "{a1b2c3d4-0000-0000-0000-000000000001}",
                "volume_offset_bytes": 1048576,
                "created_utc": "2026-11-19T04:00:00Z",
                "store_size_bytes": 536870912,
                "origin_machine": "DESKTOP-TERROR-01",
            }
        ])
        assert len(snaps) == 1
        assert snaps[0].store_size_bytes == 536870912

        events = parser.to_normalized_events(snaps)
        assert len(events) == 1
        assert events[0].source_artifact == "VSS"
        assert events[0].event_type == "VSS_SNAPSHOT_AVAILABLE"
