"""
Unit Tests for Shellbags, LNK & Jump Lists Parsers
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)
"""

import struct
from datetime import datetime, timezone

import pytest

from app.parsers.user_activity_parsers import (
    LNK_CLSID,
    LNK_HEADER_SIZE,
    JumpListParser,
    LNKParser,
    ShellbagParser,
)


def _dt_to_filetime(dt: datetime) -> int:
    epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    return int((dt - epoch).total_seconds() * 10_000_000)


def _build_synthetic_lnk_usb(target_path: str, file_size: int, dt: datetime) -> bytes:
    # Header (76 bytes)
    hdr = bytearray(LNK_HEADER_SIZE)
    struct.pack_into("<I", hdr, 0, LNK_HEADER_SIZE)
    hdr[4:20] = LNK_CLSID
    struct.pack_into("<I", hdr, 20, 0x02)  # HasLinkInfo (bit 1)
    ft = _dt_to_filetime(dt)
    struct.pack_into("<QQQ", hdr, 28, ft, ft, ft)
    struct.pack_into("<I", hdr, 52, file_size)

    # LinkInfo: VolumeID (16 bytes, DRIVE_REMOVABLE=2) + LocalBasePath
    path_bytes = target_path.encode("utf-8") + b"\x00"
    vol_id_off = 28
    vol_id = bytearray(16)
    struct.pack_into("<II", vol_id, 0, 16, 2)  # Size=16, DriveType=2 (Removable USB)
    local_base_off = vol_id_off + len(vol_id)
    info_size = local_base_off + len(path_bytes)

    info = bytearray(info_size)
    struct.pack_into("<IIIIII", info, 0, info_size, 28, 0x01, vol_id_off, local_base_off, 0)
    info[vol_id_off:vol_id_off + len(vol_id)] = vol_id
    info[local_base_off:local_base_off + len(path_bytes)] = path_bytes

    return bytes(hdr + info)


class TestUserActivityParsers:
    """Verifies LNK, Shellbags, and Jump Lists parsers."""

    def test_lnk_usb_target_parsing(self):
        dt = datetime(2026, 11, 18, 9, 15, 0, tzinfo=timezone.utc)
        lnk_bytes = _build_synthetic_lnk_usb("E:\\Secret_Plans\\targets.pdf", 204800, dt)

        parser = LNKParser()
        entry = parser.parse_buffer(lnk_bytes)
        assert entry is not None
        assert entry.target_path == "E:\\Secret_Plans\\targets.pdf"
        assert entry.file_size == 204800
        assert entry.is_removable_usb is True
        assert entry.is_network_share is False

        events = parser.to_normalized_events([entry])
        assert len(events) == 1
        assert events[0].source_artifact == "LNK"
        assert events[0].suspicion_score == 15.0

    def test_shellbags_network_and_usb_browsing(self):
        parser = ShellbagParser()
        entries = parser.parse_records([
            {"folder_path": "\\\\192.168.1.50\\exfil$", "slot": "1", "timestamp_utc": "2026-11-18T10:00:00Z"},
            {"folder_path": "E:\\USB_Drive", "slot": "2", "source_type": "USB", "timestamp_utc": "2026-11-18T10:05:00Z"},
        ])
        assert len(entries) == 2
        assert entries[0].source_type == "Network"
        assert entries[1].source_type == "USB"

        events = parser.to_normalized_events(entries)
        assert len(events) == 2
        assert events[0].event_type == "FOLDER_BROWSED"

    def test_jumplist_recent_files(self):
        parser = JumpListParser()
        entries = parser.parse_records([
            {
                "app_id": "1b4dd67f29cb1962",
                "target_path": "C:\\Users\\Suspect\\Documents\\encrypted_keys.txt",
                "access_count": 4,
                "last_accessed_utc": "2026-11-18T11:00:00Z",
            }
        ])
        assert len(entries) == 1
        assert entries[0].access_count == 4
        events = parser.to_normalized_events(entries)
        assert len(events) == 1
        assert events[0].event_type == "JUMPLIST_RECENT_FILE"
