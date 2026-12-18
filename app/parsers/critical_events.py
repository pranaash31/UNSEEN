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
