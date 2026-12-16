"""
High-Speed Windows Event Log (.evtx) & Sigma Rule Processing (Rust Sidecars)
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)

Integrates compiled Rust engines (Hayabusa & Chainsaw) via non-blocking QProcess
workers (with headless subprocess fallback) to scan millions of .evtx records
against embedded Sigma detection rules.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Union

from .base import BaseParser, NormalizedEvent

SEVERITY_SCORES: Dict[str, float] = {
    "critical": 95.0,
    "high": 80.0,
    "medium": 55.0,
    "low": 25.0,
    "informational": 5.0,
    "info": 5.0,
}


@dataclass(frozen=True)
class SigmaAlert:
    """Normalized Sigma rule detection emitted by Hayabusa or Chainsaw."""
    engine: str                     # "hayabusa" | "chainsaw"
    timestamp_utc: str
    rule_title: str
    severity: str                   # critical, high, medium, low, informational
    event_id: int
    channel: str
    computer: Optional[str] = None
    mitre_tactics: List[str] = field(default_factory=list)
    mitre_tags: List[str] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)

    @property
    def suspicion_score(self) -> float:
        return SEVERITY_SCORES.get(self.severity.lower(), 30.0)


def parse_hayabusa_json(json_text: str) -> List[SigmaAlert]:
    """Parses Hayabusa JSON/JSONL output into typed SigmaAlert objects."""
    alerts: List[SigmaAlert] = []
    stripped = json_text.strip()
    if not stripped:
        return alerts

    records: List[Dict[str, Any]] = []
    if stripped.startswith("["):
        records = json.loads(stripped)
    else:
        for line in stripped.splitlines():
            line = line.strip()
            if line:
                records.append(json.loads(line))

    for rec in records:
        alerts.append(
            SigmaAlert(
                engine="hayabusa",
                timestamp_utc=str(rec.get("Timestamp") or rec.get("timestamp") or ""),
                rule_title=str(rec.get("RuleTitle") or rec.get("rule_title") or "Unknown Rule"),
                severity=str(rec.get("Level") or rec.get("level") or "medium").lower(),
                event_id=int(rec.get("EventID") or rec.get("event_id") or 0),
                channel=str(rec.get("Channel") or rec.get("channel") or "Security"),
                computer=rec.get("Computer") or rec.get("computer"),
                mitre_tactics=list(rec.get("MitreTactics") or []),
                mitre_tags=list(rec.get("MitreTags") or []),
                details=rec.get("Details") if isinstance(rec.get("Details"), dict) else {"raw": rec},
            )
        )
    return alerts


def parse_chainsaw_json(json_text: str) -> List[SigmaAlert]:
    """Parses Chainsaw JSON output into typed SigmaAlert objects."""
    alerts: List[SigmaAlert] = []
    stripped = json_text.strip()
    if not stripped:
        return alerts

    records = json.loads(stripped)
    if not isinstance(records, list):
        return alerts

    for rec in records:
        doc = rec.get("document", {}).get("data", {}).get("Event", {})
        sys_data = doc.get("System", {})
        alerts.append(
            SigmaAlert(
                engine="chainsaw",
                timestamp_utc=str(rec.get("timestamp") or sys_data.get("TimeCreated_attributes", {}).get("SystemTime") or ""),
                rule_title=str(rec.get("name") or "Chainsaw Detection"),
                severity=str(rec.get("level") or "medium").lower(),
                event_id=int(sys_data.get("EventID") or 0),
                channel=str(sys_data.get("Channel") or "Security"),
                computer=sys_data.get("Computer"),
                mitre_tags=list(rec.get("tags") or []),
                details=rec,
            )
        )
    return alerts
