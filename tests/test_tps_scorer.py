"""
Unit Tests for Composite Triage Priority Score (TPS) Engine
Subsystem 5: AI/ML Anomaly Detection, Scoring & Recommendation Engine (SIH1744 / NIA)
"""

import pytest

from app.ml.tps_scorer import TriagePriorityScorer


class TestTriagePriorityScorer:
    """Verifies composite TPS formula, severity tiers, clamping, and ranking."""

    def test_tps_formula_and_ranking(self):
        scorer = TriagePriorityScorer()

        # 0.35*90 + 0.30*80 + 0.20*100 + 0.15*70 = 31.5 + 24.0 + 20.0 + 10.5 = 86.0
        r1 = scorer.compute_tps("ART-1", s_rule=90, s_ioc=80, s_ml_anomaly=100, s_context=70)
        assert r1.tps_score == 86.0
        assert r1.severity_tier == "CRITICAL"
        assert "0.35*Rule(90.0)" in r1.explanation

        # Low score
        r2 = scorer.compute_tps("ART-2", s_rule=10, s_ioc=0, s_ml_anomaly=20, s_context=0)
        assert r2.tps_score == 7.5
        assert r2.severity_tier == "LOW"

        # Clamped at 100.0
        r3 = scorer.compute_tps("ART-3", s_rule=150, s_ioc=150, s_ml_anomaly=150, s_context=150)
        assert r3.tps_score == 100.0

        ranked = scorer.rank_findings([r2, r1, r3])
        assert [x.artifact_id for x in ranked] == ["ART-3", "ART-1", "ART-2"]
