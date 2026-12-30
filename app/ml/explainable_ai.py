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


class ExplainableAIGenerator:
    """Generates explicit human-readable reason tags for court-defensible AI scoring."""

    def build_rationale(
        self,
        tps_result: TPSResult,
        rule_label: Optional[str] = None,
        ioc_label: Optional[str] = None,
        entropy_value: Optional[float] = None,
        ancestry: Optional[AncestryAlert] = None,
        masquerading: Optional[MasqueradingAlert] = None,
        is_off_hours: bool = False,
    ) -> ExplainableFinding:
        tags: List[str] = []

        if rule_label:
            tags.append(rule_label)
        if ioc_label:
            tags.append(ioc_label)
        if entropy_value is not None and entropy_value >= 4.5:
            tags.append(f"Shannon Entropy {entropy_value:.2f}")
        if ancestry and ancestry.is_anomalous:
            tags.append(f"Rare Chain {ancestry.chain}")
        if masquerading and masquerading.flags:
            tags.extend(masquerading.flags)
        if is_off_hours:
            tags.append("Off-Hours IST (01:00-05:00)")

        if not tags:
            tags.append("Baseline Activity")

        tps_int = int(round(tps_result.tps_score))
        badge = f"[TPS {tps_int}: {' + '.join(tags)}]"

        return ExplainableFinding(
            artifact_id=tps_result.artifact_id,
            tps_score=tps_result.tps_score,
            severity_tier=tps_result.severity_tier,
            reason_tags=tags,
            rationale_badge=badge,
        )
