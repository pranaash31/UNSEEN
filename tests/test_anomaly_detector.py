"""
Unit Tests for Unsupervised Outlier Detection (IsolationForest)
Subsystem 5: AI/ML Anomaly Detection, Scoring & Recommendation Engine (SIH1744 / NIA)
"""

import pytest

from app.ml.anomaly_detector import CaseAnomalyDetector
from app.parsers.base import NormalizedEvent


class TestIsolationForestAnomalyDetector:
    """Verifies per-case unsupervised IsolationForest outlier detection."""

    def test_isolates_anomalous_off_hours_high_entropy_event(self):
        # 19 normal business-hours events
        events = [
            NormalizedEvent(
                timestamp_utc=f"2026-12-01T06:{i:02d}:00Z",  # 11:30+ IST
                source_artifact="$MFT",
                event_type="FILE_CREATED",
                description="Normal user document saved",
                file_path="C:\\Users\\Alice\\Documents\\report.docx",
                suspicion_score=0.0,
            )
            for i in range(19)
        ]

        # 1 extreme statistical outlier (02:00 IST, high-entropy obfuscated PowerShell, high base score)
        outlier_event = NormalizedEvent(
            timestamp_utc="2026-12-01T20:30:00Z",  # 02:00 IST
            source_artifact="EVTX:PowerShell",
            event_type="POWERSHELL_SCRIPT_BLOCK",
            description="powershell.exe -nop -w hidden -enc JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAEkATwAuAE0AZQBtAG8AcgB5AFMAdAByAGUAYQBtAA==",
            file_path="C:\\Users\\Public\\beacon_implant_x86_64_encrypted.exe",
            suspicion_score=85.0,
        )
        events.append(outlier_event)

        detector = CaseAnomalyDetector(contamination=0.05, random_state=42)
        results = detector.fit_predict(events)

        assert len(results) == 20
        outlier_res = results[-1]
        assert outlier_res.is_outlier is True
        assert outlier_res.anomaly_score == 100.0
