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


class SrumParser(BaseParser):
    """Parses SRUDB.dat Network Data Usage records and flags exfiltration spikes."""

    def __init__(self, exfiltration_threshold_bytes: int = DEFAULT_EXFIL_THRESHOLD_BYTES):
        self.exfiltration_threshold_bytes = exfiltration_threshold_bytes

    @property
    def parser_name(self) -> str:
        return "WINDOWS_SRUM_NETWORK_PARSER"

    def parse_records(self, raw_records: List[Dict[str, Any]]) -> List[SRUMNetworkEntry]:
        entries: List[SRUMNetworkEntry] = []
        for rec in raw_records:
            sent = int(rec.get("BytesSent") or rec.get("bytes_sent") or 0)
            recv = int(rec.get("BytesRecvd") or rec.get("bytes_received") or 0)
            is_spike = sent >= self.exfiltration_threshold_bytes
            entries.append(
                SRUMNetworkEntry(
                    timestamp_utc=str(rec.get("TimeStamp") or rec.get("timestamp_utc") or ""),
                    app_name=str(rec.get("AppId") or rec.get("app_name") or "Unknown"),
                    user_sid=str(rec.get("UserId") or rec.get("user_sid") or "S-1-5-18"),
                    bytes_sent=sent,
                    bytes_received=recv,
                    interface_luid=rec.get("InterfaceLuid") or rec.get("interface_luid"),
                    is_exfiltration_spike=is_spike,
                )
            )
        return entries

    def aggregate_by_executable(self, entries: List[SRUMNetworkEntry]) -> Dict[str, Dict[str, int]]:
        """Aggregates total bytes_sent and bytes_received per executable."""
        totals: Dict[str, Dict[str, int]] = defaultdict(lambda: {"bytes_sent": 0, "bytes_received": 0})
        for e in entries:
            totals[e.app_name]["bytes_sent"] += e.bytes_sent
            totals[e.app_name]["bytes_received"] += e.bytes_received
        return dict(totals)

    def to_normalized_events(self, entries: List[SRUMNetworkEntry]) -> List[NormalizedEvent]:
        events: List[NormalizedEvent] = []
        for e in entries:
            mb_sent = e.bytes_sent / (1024 * 1024)
            mb_recv = e.bytes_received / (1024 * 1024)
            events.append(
                NormalizedEvent(
                    timestamp_utc=e.timestamp_utc,
                    source_artifact="SRUDB.dat",
                    event_type="EXFILTRATION_SPIKE" if e.is_exfiltration_spike else "SRUM_NETWORK_USAGE",
                    description=(
                        f"{e.app_name} (SID: {e.user_sid}) — "
                        f"Sent: {mb_sent:.2f} MB, Recv: {mb_recv:.2f} MB"
                    ),
                    file_path=e.app_name,
                    suspicion_score=85.0 if e.is_exfiltration_spike else 0.0,
                    metadata={
                        "user_sid": e.user_sid,
                        "bytes_sent": e.bytes_sent,
                        "bytes_received": e.bytes_received,
                        "is_exfiltration_spike": e.is_exfiltration_spike,
                    },
                )
            )
        return events
