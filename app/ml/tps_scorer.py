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
