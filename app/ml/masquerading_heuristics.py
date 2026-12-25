"""
Execution Path & Masquerading Heuristics
Subsystem 5: AI/ML Anomaly Detection, Scoring & Recommendation Engine (SIH1744 / NIA)

Flags binaries executing from non-standard user-writable locations
(\\AppData\\Local\\Temp, \\Users\\Public, \\ProgramData), double file
extensions (invoice.pdf.exe), and system process typosquatting
(svch0st.exe, lsass.exe outside System32).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import PureWindowsPath
from typing import List, Set

USER_WRITABLE_PATHS = (
    "\\appdata\\local\\temp",
    "\\appdata\\roaming",
    "\\users\\public",
    "\\programdata",
    "\\windows\\temp",
)

CRITICAL_SYSTEM_PROCESSES: Set[str] = {
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "services.exe",
    "smss.exe",
    "wininit.exe",
    "winlogon.exe",
    "explorer.exe",
}

_DOUBLE_EXT_RE = re.compile(
    r"\.(?:pdf|docx?|xlsx?|pptx?|txt|jpg|png|zip)\.(?:exe|scr|bat|cmd|ps1|vbs|js|hta)$",
    re.IGNORECASE,
)


def levenshtein_distance(a: str, b: str) -> int:
    """Computes edit distance between two strings for typosquatting detection."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


@dataclass(frozen=True)
class MasqueradingAlert:
    """Represents an execution path or process masquerading anomaly."""
    file_path: str
    flags: List[str] = field(default_factory=list)
    suspicion_score: float = 0.0
    reason: str = ""
