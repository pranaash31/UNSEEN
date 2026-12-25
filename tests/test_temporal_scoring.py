"""
Unit Tests for Temporal Burst & Off-Hours Scoring
Subsystem 5: AI/ML Anomaly Detection, Scoring & Recommendation Engine (SIH1744 / NIA)
"""

import pytest

from app.ml.temporal_scoring import TemporalBurstScorer, is_off_hours_ist
from app.parsers.base import NormalizedEvent


class TestTemporalScoring:
    """Verifies 01:00–05:00 IST off-hours detection and rapid deletion cascades."""

    def test_is_off_hours_ist(self):
        # 20:30 UTC == 02:00 IST (within 01:00-05:00 IST)
        assert is_off_hours_ist("2026-12-01T20:30:00Z") is True
        # 06:00 UTC == 11:30 IST (normal business hours)
        assert is_off_hours_ist("2026-12-01T06:00:00Z") is False

    def test_off_hours_burst_and_deletion_cascade(self):
        scorer = TemporalBurstScorer(deletion_window_seconds=60, deletion_threshold=4, off_hours_burst_threshold=3)
        events = [
            NormalizedEvent("2026-12-01T20:10:00Z", "$MFT", "DELETED_FILE_ENTRY", "Deleted 1"),
            NormalizedEvent("2026-12-01T20:10:10Z", "$MFT", "DELETED_FILE_ENTRY", "Deleted 2"),
            NormalizedEvent("2026-12-01T20:10:20Z", "$MFT", "DELETED_FILE_ENTRY", "Deleted 3"),
            NormalizedEvent("2026-12-01T20:10:30Z", "$Recycle.Bin", "FILE_RECYCLED", "Deleted 4"),
        ]

        alerts = scorer.analyze(events)
        types = {a.alert_type for a in alerts}
        assert "OFF_HOURS_BURST" in types
        assert "DELETION_CASCADE" in types
