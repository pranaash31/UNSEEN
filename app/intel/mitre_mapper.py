"""
MITRE ATT&CK Auto-Tagging Engine
Subsystem 4: Offline Threat Intelligence & IOC Matching Engine (SIH1744 / NIA)

Maps Sigma rule hits, YARA matches, and Registry persistence findings directly
to official MITRE ATT&CK Tactics and Techniques (e.g., TA0002 Execution / T1059.001 PowerShell).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class MitreMapping:
    tactic_id: str
    tactic_name: str
    technique_id: str
    technique_name: str

    @property
    def label(self) -> str:
        return f"{self.tactic_id} {self.tactic_name} / {self.technique_id} {self.technique_name}"


_KEYWORD_MITRE_MAP: List[tuple[tuple[str, ...], MitreMapping]] = [
    (("powershell", "t1059.001", "4104"), MitreMapping("TA0002", "Execution", "T1059.001", "PowerShell")),
    (("runonce", "run", "t1547.001"), MitreMapping("TA0003", "Persistence", "T1547.001", "Registry Run Keys / Startup Folder")),
    (("winlogon", "t1547.004"), MitreMapping("TA0003", "Persistence", "T1547.004", "Winlogon Helper DLL")),
    (("ifeo", "t1546.012"), MitreMapping("TA0003", "Persistence", "T1546.012", "Image File Execution Options Injection")),
    (("appinit_dlls", "t1546.010"), MitreMapping("TA0003", "Persistence", "T1546.010", "AppInit DLLs")),
    (("services", "7045", "t1543.003"), MitreMapping("TA0003", "Persistence", "T1543.003", "Windows Service")),
    (("4698", "scheduled_task"), MitreMapping("TA0003", "Persistence", "T1053.005", "Scheduled Task")),
    (("ransomware", "t1486"), MitreMapping("TA0040", "Impact", "T1486", "Data Encrypted for Impact")),
    (("keylogger", "t1056.001"), MitreMapping("TA0009", "Collection", "T1056.001", "Keylogging")),
    (("webshell", "t1505.003"), MitreMapping("TA0003", "Persistence", "T1505.003", "Web Shell")),
    (("rat", "c2", "sysmon_network"), MitreMapping("TA0011", "Command and Control", "T1071", "Application Layer Protocol")),
    (("timestomp", "t1070.006"), MitreMapping("TA0005", "Defense Evasion", "T1070.006", "Timestomp")),
]


class MitreTagger:
    """Automatically tags DFIR findings with official MITRE ATT&CK Tactics & Techniques."""

    def tag_finding(self, text: str, category: Optional[str] = None) -> List[MitreMapping]:
        combined = f"{text} {category or ''}".lower()
        mappings: List[MitreMapping] = []
        seen_ids = set()
        for keywords, mapping in _KEYWORD_MITRE_MAP:
            if any(kw in combined for kw in keywords):
                if mapping.technique_id not in seen_ids:
                    seen_ids.add(mapping.technique_id)
                    mappings.append(mapping)
        return mappings

    def enrich_metadata(self, metadata: Dict[str, Any], text: str, category: Optional[str] = None) -> Dict[str, Any]:
        tags = self.tag_finding(text, category=category)
        enriched = dict(metadata)
        enriched["mitre_attack"] = [t.label for t in tags]
        return enriched
