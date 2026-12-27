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
