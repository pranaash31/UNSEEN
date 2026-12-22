"""
System Resource Usage Monitor (SRUDB.dat) Network Parser
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)

Parses Windows ESE database (SRUDB.dat) Network Data Usage tables
({973F5D5C-1D90-4944-BE8E-24B94231A174}) to quantify exact bytes sent and
received per executable and user SID—pinpointing data exfiltration spikes.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from .base import BaseParser, NormalizedEvent

SRUM_NETWORK_DATA_TABLE_GUID = "{973F5D5C-1D90-4944-BE8E-24B94231A174}"
DEFAULT_EXFIL_THRESHOLD_BYTES = 50 * 1024 * 1024  # 50 MB outbound spike threshold


@dataclass(frozen=True)
class SRUMNetworkEntry:
    """Parsed SRUDB.dat Network Data Usage record."""
    timestamp_utc: str
    app_name: str
    user_sid: str
    bytes_sent: int
    bytes_received: int
    interface_luid: Optional[str] = None
    is_exfiltration_spike: bool = False
