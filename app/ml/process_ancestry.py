"""
Process Ancestry Rarity Scorer
Subsystem 5: AI/ML Anomaly Detection, Scoring & Recommendation Engine (SIH1744 / NIA)

Scores abnormal parent-child execution chains (e.g., winword.exe -> cmd.exe ->
powershell.exe or explorer.exe -> rundll32.exe).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PureWindowsPath
from typing import Dict, List, Set, Tuple

# (parent_process, child_process) -> (rarity_score, reason)
ABNORMAL_PARENT_CHILD_RULES: Dict[Tuple[str, str], Tuple[float, str]] = {
    ("winword.exe", "cmd.exe"): (85.0, "Office macro spawning command shell"),
    ("winword.exe", "powershell.exe"): (90.0, "Office macro spawning PowerShell"),
    ("excel.exe", "cmd.exe"): (85.0, "Excel spawning command shell"),
    ("excel.exe", "powershell.exe"): (90.0, "Excel spawning PowerShell"),
    ("cmd.exe", "powershell.exe"): (65.0, "Command shell chaining into PowerShell"),
    ("explorer.exe", "rundll32.exe"): (70.0, "Explorer directly invoking rundll32 LOLBin"),
    ("explorer.exe", "mshta.exe"): (80.0, "Explorer invoking mshta LOLBin"),
    ("wmiprvse.exe", "powershell.exe"): (85.0, "WMI lateral movement spawning PowerShell"),
    ("services.exe", "cmd.exe"): (80.0, "Service Control Manager spawning cmd.exe"),
}

LOLBIN_CHILDREN: Set[str] = {
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "mshta.exe",
    "certutil.exe",
    "bitsadmin.exe",
}


@dataclass(frozen=True)
class AncestryAlert:
    """Represents an abnormal parent-child process execution chain."""
    chain: str
    rarity_score: float
    is_anomalous: bool
    reason: str
