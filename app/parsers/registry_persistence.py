"""
Windows Registry Hive Forensics — Persistence Mechanisms
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)

Audits Run, RunOnce, Winlogon, Image File Execution Options (IFEO),
AppInit_DLLs, and Services keys across SOFTWARE, SYSTEM, and NTUSER.DAT.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from .base import BaseParser, NormalizedEvent

# Registry key substring -> (Persistence Category, Hive, Base Suspicion Score)
PERSISTENCE_KEY_CATALOG: Dict[str, tuple[str, str, float]] = {
    "currentversion\\runonce": ("RunOnce", "SOFTWARE/NTUSER.DAT", 60.0),
    "currentversion\\run": ("Run", "SOFTWARE/NTUSER.DAT", 50.0),
    "winlogon": ("Winlogon", "SOFTWARE", 65.0),
    "image file execution options": ("IFEO", "SOFTWARE", 80.0),
    "appinit_dlls": ("AppInit_DLLs", "SOFTWARE", 85.0),
    "controlset001\\services": ("Services", "SYSTEM", 55.0),
    "currentcontrolset\\services": ("Services", "SYSTEM", 55.0),
}


@dataclass(frozen=True)
class RegistryPersistenceEntry:
    """Audited Windows Registry persistence entry."""
    hive: str                       # SOFTWARE | SYSTEM | NTUSER.DAT
    category: str                   # Run | RunOnce | Winlogon | IFEO | AppInit_DLLs | Services
    key_path: str
    value_name: str
    value_data: str
    last_write_utc: Optional[str]
    suspicion_score: float
    is_suspicious_path: bool = False


_SUSPICIOUS_INDICATORS = (
    "\\temp\\",
    "\\appdata\\",
    "\\public\\",
    "powershell",
    "cmd.exe",
    "rundll32",
    "regsvr32",
    "mshta",
    "-enc ",
)


class RegistryPersistenceParser(BaseParser):
    """Audits Windows Registry persistence keys across SOFTWARE, SYSTEM, and NTUSER.DAT."""

    @property
    def parser_name(self) -> str:
        return "WINDOWS_REGISTRY_PERSISTENCE_PARSER"

    def audit_records(self, raw_records: List[Dict[str, Any]]) -> List[RegistryPersistenceEntry]:
        """Audits extracted registry key/value records for persistence mechanisms."""
        entries: List[RegistryPersistenceEntry] = []

        for rec in raw_records:
            key_path = str(rec.get("key_path") or "")
            key_lower = key_path.lower()
            val_name = str(rec.get("value_name") or "")
            val_data = str(rec.get("value_data") or "")
            hive = str(rec.get("hive") or "SOFTWARE")
            last_write = rec.get("last_write_utc") or rec.get("timestamp_utc")

            # Match against persistence key catalog
            matched = None
            for pattern, info in PERSISTENCE_KEY_CATALOG.items():
                if pattern in key_lower or (pattern == "appinit_dlls" and val_name.lower() == "appinit_dlls"):
                    matched = info
                    break

            if not matched:
                continue

            category, _default_hive, base_score = matched
            data_lower = val_data.lower()
            is_suspicious = any(ind in data_lower for ind in _SUSPICIOUS_INDICATORS)
            score = min(100.0, base_score + (25.0 if is_suspicious else 0.0))

            entries.append(
                RegistryPersistenceEntry(
                    hive=hive,
                    category=category,
                    key_path=key_path,
                    value_name=val_name,
                    value_data=val_data,
                    last_write_utc=last_write,
                    suspicion_score=score,
                    is_suspicious_path=is_suspicious,
                )
            )
        return entries

    def to_normalized_events(self, entries: List[RegistryPersistenceEntry]) -> List[NormalizedEvent]:
        return [
            NormalizedEvent(
                timestamp_utc=e.last_write_utc or "",
                source_artifact=f"Registry:{e.hive}",
                event_type=f"PERSISTENCE_{e.category.upper()}",
                description=f"[{e.category}] {e.key_path}\\{e.value_name} = {e.value_data}",
                file_path=e.value_data,
                suspicion_score=e.suspicion_score,
                metadata={
                    "hive": e.hive,
                    "category": e.category,
                    "key_path": e.key_path,
                    "value_name": e.value_name,
                    "is_suspicious_path": e.is_suspicious_path,
                },
            )
            for e in entries
        ]
