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
