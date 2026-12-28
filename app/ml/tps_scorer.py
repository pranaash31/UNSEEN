"""
Composite Triage Priority Score (TPS) Engine
Subsystem 5: AI/ML Anomaly Detection, Scoring & Recommendation Engine (SIH1744 / NIA)

Computes an explainable Triage Priority Score (0 to 100) for every artifact:
  TPS = min(100, 0.35 * S_rule + 0.30 * S_ioc + 0.20 * S_ml_anomaly + 0.15 * S_context)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass(frozen=True)
class TPSWeights:
    rule: float = 0.35
    ioc: float = 0.30
    ml_anomaly: float = 0.20
    context: float = 0.15


@dataclass(frozen=True)
class TPSResult:
    """Explainable Composite Triage Priority Score (TPS) for a single artifact."""
    artifact_id: str
    tps_score: float                # 0.0 to 100.0
    severity_tier: str              # CRITICAL | HIGH | MEDIUM | LOW
    s_rule: float
    s_ioc: float
    s_ml_anomaly: float
    s_context: float
    explanation: str
    metadata: Dict[str, Any] = field(default_factory=dict)


def _severity_from_tps(tps: float) -> str:
    if tps >= 80.0:
        return "CRITICAL"
    if tps >= 60.0:
        return "HIGH"
    if tps >= 30.0:
        return "MEDIUM"
    return "LOW"


class TriagePriorityScorer:
    """Computes and ranks explainable Composite Triage Priority Scores (TPS)."""

    def __init__(self, weights: TPSWeights = TPSWeights()):
        self.weights = weights

    def compute_tps(
        self,
        artifact_id: str,
        s_rule: float = 0.0,
        s_ioc: float = 0.0,
        s_ml_anomaly: float = 0.0,
        s_context: float = 0.0,
        metadata: Dict[str, Any] | None = None,
    ) -> TPSResult:
        r = max(0.0, min(100.0, float(s_rule)))
        i = max(0.0, min(100.0, float(s_ioc)))
        m = max(0.0, min(100.0, float(s_ml_anomaly)))
        c = max(0.0, min(100.0, float(s_context)))

        raw_tps = (
            self.weights.rule * r
            + self.weights.ioc * i
            + self.weights.ml_anomaly * m
            + self.weights.context * c
        )
        tps = round(min(100.0, raw_tps), 2)
        tier = _severity_from_tps(tps)
        explanation = (
            f"TPS={tps} ({tier}): "
            f"0.35*Rule({r:.1f}) + 0.30*IOC({i:.1f}) + 0.20*ML({m:.1f}) + 0.15*Context({c:.1f})"
        )

        return TPSResult(
            artifact_id=artifact_id,
            tps_score=tps,
            severity_tier=tier,
            s_rule=r,
            s_ioc=i,
            s_ml_anomaly=m,
            s_context=c,
            explanation=explanation,
            metadata=metadata or {},
        )

    def rank_findings(self, results: List[TPSResult]) -> List[TPSResult]:
        """Sorts TPSResult items by descending TPS score."""
        return sorted(results, key=lambda x: x.tps_score, reverse=True)
