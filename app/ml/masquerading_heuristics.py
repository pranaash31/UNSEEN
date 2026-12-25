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


class MasqueradingDetector:
    """Detects execution from user-writable paths, double extensions, and process typosquatting."""

    def inspect_path(self, file_path: str) -> MasqueradingAlert:
        normalized = file_path.replace("/", "\\").lower()
        name = PureWindowsPath(normalized).name
        flags: List[str] = []
        reasons: List[str] = []
        score = 0.0

        # 1. User-writable execution path
        if any(p in normalized for p in USER_WRITABLE_PATHS):
            flags.append("USER_WRITABLE_PATH")
            reasons.append("Executes from user-writable directory")
            score += 40.0

        # 2. Double file extension (e.g., invoice.pdf.exe)
        if _DOUBLE_EXT_RE.search(name):
            flags.append("DOUBLE_EXTENSION")
            reasons.append("Double file extension masquerading")
            score += 55.0

        # 3. System process outside System32 / SysWOW64
        if name in CRITICAL_SYSTEM_PROCESSES:
            is_legit_dir = (
                "\\windows\\system32\\" in normalized
                or "\\windows\\syswow64\\" in normalized
                or (name == "explorer.exe" and "\\windows\\explorer.exe" in normalized)
            )
            if not is_legit_dir:
                flags.append("SYSTEM_PROCESS_OUTSIDE_SYSTEM32")
                reasons.append(f"System binary '{name}' executing outside System32")
                score += 75.0
        else:
            # 4. System process typosquatting (edit distance 1 or 2, e.g., svch0st.exe)
            for sys_proc in CRITICAL_SYSTEM_PROCESSES:
                dist = levenshtein_distance(name, sys_proc)
                if 1 <= dist <= 2:
                    flags.append("PROCESS_TYPOSQUATTING")
                    reasons.append(f"Typosquatted system binary '{name}' (resembles '{sys_proc}')")
                    score += 80.0
                    break

        return MasqueradingAlert(
            file_path=file_path,
            flags=flags,
            suspicion_score=min(100.0, score),
            reason="; ".join(reasons) if reasons else "Clean",
        )
