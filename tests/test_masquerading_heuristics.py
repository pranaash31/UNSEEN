"""
Unit Tests for Execution Path & Masquerading Heuristics
Subsystem 5: AI/ML Anomaly Detection, Scoring & Recommendation Engine (SIH1744 / NIA)
"""

import pytest

from app.ml.masquerading_heuristics import MasqueradingDetector


class TestMasqueradingHeuristics:
    """Verifies user-writable path, double extension, and typosquatting detection."""

    def test_flags_user_writable_and_double_extension(self):
        det = MasqueradingDetector()
        res = det.inspect_path("C:\\Users\\Suspect\\AppData\\Local\\Temp\\invoice.pdf.exe")
        assert "USER_WRITABLE_PATH" in res.flags
        assert "DOUBLE_EXTENSION" in res.flags
        assert res.suspicion_score == 95.0

    def test_flags_typosquatting_and_outside_system32(self):
        det = MasqueradingDetector()

        typo = det.inspect_path("C:\\ProgramData\\svch0st.exe")
        assert "USER_WRITABLE_PATH" in typo.flags
        assert "PROCESS_TYPOSQUATTING" in typo.flags
        assert typo.suspicion_score == 100.0

        outside = det.inspect_path("C:\\Users\\Public\\lsass.exe")
        assert "SYSTEM_PROCESS_OUTSIDE_SYSTEM32" in outside.flags
        assert outside.suspicion_score == 100.0

        legit = det.inspect_path("C:\\Windows\\System32\\svchost.exe")
        assert legit.flags == []
        assert legit.suspicion_score == 0.0
