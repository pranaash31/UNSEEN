"""
Windows Prefetch (.pf) Parser
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)

Parses Windows Prefetch (.pf) files (v17 WinXP, v23 Win7, v26 Win8.1, v30 Win10/11)
to extract executable name, run count, last execution timestamps, and loaded DLLs/files.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import List, Optional

from .base import BaseParser, NormalizedEvent
from .mft_parser import filetime_to_iso

PF_SIGNATURE_SCCA = b"SCCA"
PF_SIGNATURE_MAM = b"MAM\x04"  # Windows 10/11 compressed Prefetch


@dataclass(frozen=True)
class PrefetchEntry:
    """Parsed Windows Prefetch (.pf) execution artifact."""
    version: int
    executable_name: str
    prefetch_hash: str
    run_count: int
    last_run_times_utc: List[str] = field(default_factory=list)
    loaded_files: List[str] = field(default_factory=list)


class PrefetchParser(BaseParser):
    """Pure-Python parser for uncompressed Windows Prefetch (.pf) structures."""

    @property
    def parser_name(self) -> str:
        return "WINDOWS_PREFETCH_PARSER"

    def parse_buffer(self, data: bytes) -> Optional[PrefetchEntry]:
        """Parses an uncompressed .pf buffer (v17, v23, v26, v30)."""
        if len(data) < 84:
            return None

        if data[:4] == PF_SIGNATURE_MAM:
            # Compressed Win10/11 MAM\x04 stream; requires external XpressHuffman decompressor
            return None

        if data[4:8] != PF_SIGNATURE_SCCA:
            return None

        version = struct.unpack_from("<I", data, 0)[0]
        raw_name = data[16:76]
        exe_name = raw_name.decode("utf-16le", errors="replace").split("\x00", 1)[0]
        pf_hash = f"{struct.unpack_from('<I', data, 76)[0]:08X}"

        # File metrics / strings section offsets
        filename_strings_off = struct.unpack_from("<I", data, 100)[0] if len(data) >= 108 else 0
        filename_strings_size = struct.unpack_from("<I", data, 104)[0] if len(data) >= 108 else 0

        loaded_files: List[str] = []
        if filename_strings_off > 0 and filename_strings_off + filename_strings_size <= len(data):
            raw_strings = data[filename_strings_off:filename_strings_off + filename_strings_size]
            decoded = raw_strings.decode("utf-16le", errors="replace")
            loaded_files = [s for s in decoded.split("\x00") if s]

        # Run count & last run timestamps vary by version
        last_run_times: List[str] = []
        run_count = 0

        if version == 17 and len(data) >= 152:  # WinXP
            ft = struct.unpack_from("<Q", data, 120)[0]
            iso = filetime_to_iso(ft)
            if iso:
                last_run_times.append(iso)
            run_count = struct.unpack_from("<I", data, 144)[0]
        elif version == 23 and len(data) >= 160:  # Win7
            ft = struct.unpack_from("<Q", data, 128)[0]
            iso = filetime_to_iso(ft)
            if iso:
                last_run_times.append(iso)
            run_count = struct.unpack_from("<I", data, 152)[0]
        elif version in (26, 30) and len(data) >= 212:  # Win8.1 / Win10 / Win11
            for i in range(8):
                ft = struct.unpack_from("<Q", data, 128 + i * 8)[0]
                iso = filetime_to_iso(ft)
                if iso:
                    last_run_times.append(iso)
            run_count = struct.unpack_from("<I", data, 208)[0] if version == 30 else struct.unpack_from("<I", data, 200)[0]

        return PrefetchEntry(
            version=version,
            executable_name=exe_name,
            prefetch_hash=pf_hash,
            run_count=run_count,
            last_run_times_utc=last_run_times,
            loaded_files=loaded_files,
        )

    def to_normalized_events(self, entries: List[PrefetchEntry]) -> List[NormalizedEvent]:
        """Normalizes Prefetch execution records into chronological events."""
        events: List[NormalizedEvent] = []
        for entry in entries:
            for ts in entry.last_run_times_utc:
                events.append(
                    NormalizedEvent(
                        timestamp_utc=ts,
                        source_artifact="Prefetch",
                        event_type="PROGRAM_EXECUTED",
                        description=f"Executed {entry.executable_name} (Run Count: {entry.run_count}, DLLs/Files: {len(entry.loaded_files)})",
                        file_path=entry.executable_name,
                        suspicion_score=0.0,
                        metadata={
                            "executable_name": entry.executable_name,
                            "prefetch_hash": entry.prefetch_hash,
                            "run_count": entry.run_count,
                            "loaded_files_count": len(entry.loaded_files),
                        },
                    )
                )
        return events
