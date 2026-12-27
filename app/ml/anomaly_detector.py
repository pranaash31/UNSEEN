"""
Unsupervised Outlier Detection (IsolationForest)
Subsystem 5: AI/ML Anomaly Detection, Scoring & Recommendation Engine (SIH1744 / NIA)

Trained dynamically per case on normalized event features to isolate statistical
anomalies without requiring external cloud updates or labeled training data.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List

import numpy as np
from sklearn.ensemble import IsolationForest

from app.parsers.base import NormalizedEvent
from .feature_engineering import string_entropy
from .temporal_scoring import is_off_hours_ist


@dataclass(frozen=True)
class AnomalyResult:
    """Unsupervised IsolationForest outlier assessment for a NormalizedEvent."""
    event: NormalizedEvent
    is_outlier: bool
    raw_decision_score: float
    anomaly_score: float            # Normalized 0.0 to 100.0


def event_to_feature_row(event: NormalizedEvent) -> List[float]:
    """Converts a NormalizedEvent into a 5-dimensional numeric feature vector."""
    desc = event.description or ""
    path = event.file_path or ""
    return [
        string_entropy(desc),
        float(len(desc)),
        1.0 if is_off_hours_ist(event.timestamp_utc) else 0.0,
        float(event.suspicion_score),
        float(len(path)),
    ]


class CaseAnomalyDetector:
    """
    Dynamically trains an unsupervised IsolationForest per case to isolate
    statistical outliers without labeled training data or cloud updates.
    """

    def __init__(self, contamination: float = 0.05, random_state: int = 42):
        self.contamination = contamination
        self.random_state = random_state

    def fit_predict(self, events: List[NormalizedEvent]) -> List[AnomalyResult]:
        if not events:
            return []
        if len(events) < 5:
            return [
                AnomalyResult(
                    event=e,
                    is_outlier=e.suspicion_score >= 50.0,
                    raw_decision_score=0.0,
                    anomaly_score=float(e.suspicion_score),
                )
                for e in events
            ]

        X = np.array([event_to_feature_row(e) for e in events], dtype=float)
        model = IsolationForest(
            contamination=self.contamination,
            random_state=self.random_state,
            n_estimators=100,
        )
        preds = model.fit_predict(X)          # -1 = outlier, 1 = inlier
        scores = model.decision_function(X)   # lower = more anomalous

        s_min, s_max = float(scores.min()), float(scores.max())
        span = (s_max - s_min) if (s_max - s_min) > 1e-9 else 1.0

        results: List[AnomalyResult] = []
        for idx, event in enumerate(events):
            raw_s = float(scores[idx])
            # Invert & normalize decision_function to 0..100 (higher = more anomalous)
            norm_score = round(((s_max - raw_s) / span) * 100.0, 2)
            results.append(
                AnomalyResult(
                    event=event,
                    is_outlier=bool(preds[idx] == -1),
                    raw_decision_score=raw_s,
                    anomaly_score=norm_score,
                )
            )
        return results
