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
