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


def _exe_name(path_or_name: str) -> str:
    return PureWindowsPath(path_or_name.replace("/", "\\").lower()).name


class ProcessAncestryScorer:
    """Scores single parent-child pairs and multi-hop process ancestry chains."""

    def score_pair(self, parent: str, child: str) -> AncestryAlert:
        p = _exe_name(parent)
        c = _exe_name(child)
        chain_str = f"{p} -> {c}"

        if (p, c) in ABNORMAL_PARENT_CHILD_RULES:
            score, reason = ABNORMAL_PARENT_CHILD_RULES[(p, c)]
            return AncestryAlert(chain=chain_str, rarity_score=score, is_anomalous=True, reason=reason)

        if c in LOLBIN_CHILDREN and p not in ("explorer.exe", "services.exe", "svchost.exe"):
            return AncestryAlert(
                chain=chain_str,
                rarity_score=50.0,
                is_anomalous=True,
                reason=f"Unusual parent '{p}' spawning LOLBin '{c}'",
            )

        return AncestryAlert(chain=chain_str, rarity_score=0.0, is_anomalous=False, reason="Normal ancestry")

    def score_chain(self, processes: List[str]) -> AncestryAlert:
        """Scores a multi-hop process chain (e.g., ['winword.exe', 'cmd.exe', 'powershell.exe'])."""
        if len(processes) < 2:
            return AncestryAlert(chain=" -> ".join(processes), rarity_score=0.0, is_anomalous=False, reason="Single process")

        max_score = 0.0
        reasons: List[str] = []
        for i in range(len(processes) - 1):
            hop = self.score_pair(processes[i], processes[i + 1])
            if hop.is_anomalous:
                max_score = max(max_score, hop.rarity_score)
                reasons.append(hop.reason)

        # Multi-hop escalation bonus
        if len(reasons) >= 2:
            max_score = min(100.0, max_score + 10.0)

        chain_str = " -> ".join(_exe_name(p) for p in processes)
        return AncestryAlert(
            chain=chain_str,
            rarity_score=max_score,
            is_anomalous=bool(reasons),
            reason="; ".join(reasons) if reasons else "Normal ancestry",
        )
