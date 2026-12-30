"""
Explainable AI Rationale Generator
Subsystem 5: AI/ML Anomaly Detection, Scoring & Recommendation Engine (SIH1744 / NIA)

Generates explicit human-readable reason tags for every scored artifact, e.g.:
  [TPS 94: Sigma Critical + Shannon Entropy 7.72 + Rare Parent winword.exe + Execution from AppData\Temp]
so investigators can defend findings in court without black-box ambiguity.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

from .masquerading_heuristics import MasqueradingAlert
from .process_ancestry import AncestryAlert
from .tps_scorer import TPSResult


@dataclass(frozen=True)
class ExplainableFinding:
    """Court-defensible, human-readable AI rationale for a scored artifact."""
    artifact_id: str
    tps_score: float
    severity_tier: str
    reason_tags: List[str] = field(default_factory=list)
    rationale_badge: str = ""
