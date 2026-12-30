"""
Unit Tests for Explainable AI Rationale Generator
Subsystem 5: AI/ML Anomaly Detection, Scoring & Recommendation Engine (SIH1744 / NIA)
"""

import pytest

from app.ml.explainable_ai import ExplainableAIGenerator
from app.ml.masquerading_heuristics import MasqueradingDetector
from app.ml.process_ancestry import ProcessAncestryScorer
from app.ml.tps_scorer import TriagePriorityScorer


class TestExplainableAI:
    """Verifies court-defensible human-readable rationale badge generation."""

    def test_rationale_badge_generation(self):
        tps = TriagePriorityScorer().compute_tps("ART-94", s_rule=95, s_ioc=90, s_ml_anomaly=95, s_context=95)
        ancestry = ProcessAncestryScorer().score_pair("winword.exe", "powershell.exe")
        masq = MasqueradingDetector().inspect_path("C:\\Users\\Suspect\\AppData\\Local\\Temp\\implant.exe")

        finding = ExplainableAIGenerator().build_rationale(
            tps_result=tps,
            rule_label="Sigma Critical",
            entropy_value=7.72,
            ancestry=ancestry,
            masquerading=masq,
            is_off_hours=True,
        )

        assert finding.tps_score >= 90.0
        assert finding.rationale_badge.startswith("[TPS ")
        assert "Sigma Critical" in finding.rationale_badge
        assert "Shannon Entropy 7.72" in finding.rationale_badge
        assert "Rare Chain winword.exe -> powershell.exe" in finding.rationale_badge
        assert "USER_WRITABLE_PATH" in finding.rationale_badge
        assert "Off-Hours IST (01:00-05:00)" in finding.rationale_badge
