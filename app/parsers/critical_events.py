"""
Critical Windows Security & Sysmon Event Focus
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)

Prioritizes high-value authentication, privilege escalation, persistence,
execution, network, and PowerShell script block events.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .base import BaseParser, NormalizedEvent

# (Channel/Provider hint, EventID) -> (Category, EventType, BaseSuspicionScore, MITRE Tactic)
CRITICAL_EVENT_CATALOG: Dict[Tuple[str, int], Tuple[str, str, float, str]] = {
    ("Security", 4624): ("Authentication", "LOGON_SUCCESS", 10.0, "Initial Access / Lateral Movement"),
    ("Security", 4625): ("Authentication", "LOGON_FAILED", 35.0, "Credential Access"),
    ("Security", 4648): ("Authentication", "EXPLICIT_CREDENTIALS_LOGON", 45.0, "Lateral Movement"),
    ("Security", 4672): ("Privilege Escalation", "SPECIAL_PRIVILEGES_ASSIGNED", 50.0, "Privilege Escalation"),
    ("System", 7045): ("Persistence", "SERVICE_INSTALLED", 70.0, "Persistence"),
    ("Security", 4698): ("Persistence", "SCHEDULED_TASK_CREATED", 70.0, "Persistence"),
    ("Security", 4688): ("Execution", "PROCESS_CREATED", 30.0, "Execution"),
    ("Sysmon", 1): ("Execution", "SYSMON_PROCESS_CREATE", 35.0, "Execution"),
    ("Sysmon", 3): ("Network", "SYSMON_NETWORK_CONNECT", 40.0, "Command and Control"),
    ("PowerShell", 4104): ("Execution", "POWERSHELL_SCRIPT_BLOCK", 65.0, "Execution"),
}


@dataclass(frozen=True)
class CriticalEvent:
    """Prioritized high-value Windows Security, System, Sysmon, or PowerShell event."""
    event_id: int
    channel: str
    category: str
    event_type: str
    timestamp_utc: str
    computer: Optional[str]
    suspicion_score: float
    mitre_tactic: str
    summary: str
    details: Dict[str, Any] = field(default_factory=dict)


def _normalize_channel_hint(channel: str, event_id: int) -> str:
    ch = channel.lower()
    if "sysmon" in ch or event_id in (1, 3):
        return "Sysmon"
    if "powershell" in ch or event_id == 4104:
        return "PowerShell"
    if "system" in ch or event_id == 7045:
        return "System"
    return "Security"


class CriticalEventFilter(BaseParser):
    """Filters and prioritizes critical Windows Security, System, Sysmon, and PowerShell events."""

    @property
    def parser_name(self) -> str:
        return "CRITICAL_SECURITY_SYSMON_FILTER"

    def classify_event(self, raw: Dict[str, Any]) -> Optional[CriticalEvent]:
        """Returns a CriticalEvent if the raw record matches a prioritized Event ID, else None."""
        event_id = int(raw.get("EventID") or raw.get("event_id") or 0)
        channel = str(raw.get("Channel") or raw.get("channel") or "Security")
        hint = _normalize_channel_hint(channel, event_id)

        spec = CRITICAL_EVENT_CATALOG.get((hint, event_id))
        if not spec:
            return None

        category, event_type, score, tactic = spec
        ts = str(raw.get("Timestamp") or raw.get("timestamp_utc") or "")
        computer = raw.get("Computer") or raw.get("computer")
        summary = str(raw.get("Summary") or raw.get("summary") or f"{event_type} (EventID {event_id})")

        return CriticalEvent(
            event_id=event_id,
            channel=channel,
            category=category,
            event_type=event_type,
            timestamp_utc=ts,
            computer=computer,
            suspicion_score=score,
            mitre_tactic=tactic,
            summary=summary,
            details=raw,
        )

    def filter_events(self, raw_records: List[Dict[str, Any]]) -> List[CriticalEvent]:
        """Filters a list of raw event records down to prioritized critical events."""
        results: List[CriticalEvent] = []
        for rec in raw_records:
            ce = self.classify_event(rec)
            if ce is not None:
                results.append(ce)
        return results

    def to_normalized_events(self, events: List[CriticalEvent]) -> List[NormalizedEvent]:
        return [
            NormalizedEvent(
                timestamp_utc=ev.timestamp_utc,
                source_artifact=f"EVTX:{ev.channel}",
                event_type=ev.event_type,
                description=f"[{ev.category}] {ev.summary}",
                file_path=ev.computer,
                suspicion_score=ev.suspicion_score,
                metadata={
                    "event_id": ev.event_id,
                    "channel": ev.channel,
                    "mitre_tactic": ev.mitre_tactic,
                },
            )
            for ev in events
        ]
