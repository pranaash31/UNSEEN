"""
Unit Tests for Windows Execution Artifacts (Prefetch, Shimcache, Amcache)
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)
"""

import struct
from datetime import datetime, timezone

import pytest

from app.parsers.execution_artifacts import AmcacheParser, ShimcacheParser
from app.parsers.prefetch_parser import PrefetchParser


def _dt_to_filetime(dt: datetime) -> int:
    epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    return int((dt - epoch).total_seconds() * 10_000_000)


def _build_synthetic_prefetch_v30(exe_name: str, run_count: int, run_dt: datetime, dlls: list[str]) -> bytes:
    strings_raw = ("\x00".join(dlls) + "\x00").encode("utf-16le")
    strings_off = 256
    buf = bytearray(strings_off + len(strings_raw))

    struct.pack_into("<I", buf, 0, 30)  # Win10/11 v30
    buf[4:8] = b"SCCA"
    encoded_name = exe_name.encode("utf-16le")[:58]
    buf[16:16 + len(encoded_name)] = encoded_name
    struct.pack_into("<I", buf, 76, 0xDEADBEEF)
    struct.pack_into("<II", buf, 100, strings_off, len(strings_raw))
    struct.pack_into("<Q", buf, 128, _dt_to_filetime(run_dt))
    struct.pack_into("<I", buf, 208, run_count)
    buf[strings_off:strings_off + len(strings_raw)] = strings_raw
    return bytes(buf)


def _build_synthetic_shimcache_win10(file_path: str, mod_dt: datetime) -> bytes:
    header = bytearray(48)
    struct.pack_into("<I", header, 0, 48)

    path_bytes = file_path.encode("utf-16le")
    entry_body_len = 2 + len(path_bytes) + 8 + 4  # path_len(2) + path + ft(8) + blob_size(4)
    entry = bytearray(12 + entry_body_len)
    entry[0:4] = b"10ts"
    struct.pack_into("<I", entry, 8, entry_body_len)
    struct.pack_into("<H", entry, 12, len(path_bytes))
    entry[14:14 + len(path_bytes)] = path_bytes
    struct.pack_into("<Q", entry, 14 + len(path_bytes), _dt_to_filetime(mod_dt))
    struct.pack_into("<I", entry, 14 + len(path_bytes) + 8, 0)
    return bytes(header + entry)


class TestWindowsExecutionArtifacts:
    """Verifies Prefetch, Shimcache, and Amcache parsers."""

    def test_prefetch_v30_parsing(self):
        run_dt = datetime(2026, 11, 15, 14, 30, 0, tzinfo=timezone.utc)
        pf_bytes = _build_synthetic_prefetch_v30(
            exe_name="MIMIKATZ.EXE",
            run_count=7,
            run_dt=run_dt,
            dlls=["\\VOLUME{01}\\WINDOWS\\SYSTEM32\\NTDLL.DLL", "\\VOLUME{01}\\USERS\\PUBLIC\\MIMIKATZ.EXE"],
        )

        parser = PrefetchParser()
        entry = parser.parse_buffer(pf_bytes)
        assert entry is not None
        assert entry.executable_name == "MIMIKATZ.EXE"
        assert entry.prefetch_hash == "DEADBEEF"
        assert entry.run_count == 7
        assert len(entry.last_run_times_utc) == 1
        assert len(entry.loaded_files) == 2

        events = parser.to_normalized_events([entry])
        assert len(events) == 1
        assert events[0].event_type == "PROGRAM_EXECUTED"

    def test_shimcache_win10_parsing(self):
        mod_dt = datetime(2026, 11, 15, 10, 0, 0, tzinfo=timezone.utc)
        blob = _build_synthetic_shimcache_win10("C:\\Temp\\deleted_implant.exe", mod_dt)

        parser = ShimcacheParser()
        entries = parser.parse_buffer(blob)
        assert len(entries) == 1
        assert entries[0].file_path == "C:\\Temp\\deleted_implant.exe"
        assert entries[0].cache_order == 0

        events = parser.to_normalized_events(entries)
        assert len(events) == 1
        assert events[0].source_artifact == "Shimcache"

    def test_amcache_normalization(self):
        parser = AmcacheParser()
        entries = parser.parse_records([
            {
                "LowerCaseLongPath": "c:\\users\\admin\\appdata\\local\\temp\\beacon.exe",
                "FileId": "0000a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
                "Size": 81920,
                "Publisher": "Unknown",
                "LinkDate": "2026-11-15T08:00:00Z",
            }
        ])
        assert len(entries) == 1
        assert entries[0].sha1 == "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
        events = parser.to_normalized_events(entries)
        assert len(events) == 1
        assert events[0].source_artifact == "Amcache"
