"""
Unit Tests for Process Ancestry Rarity Scorer
Subsystem 5: AI/ML Anomaly Detection, Scoring & Recommendation Engine (SIH1744 / NIA)
"""

import pytest

from app.ml.process_ancestry import ProcessAncestryScorer


class TestProcessAncestryRarity:
    """Verifies abnormal parent-child and multi-hop process chain scoring."""

    def test_abnormal_multi_hop_and_benign_chains(self):
        scorer = ProcessAncestryScorer()

        # winword.exe -> cmd.exe -> powershell.exe
        macro_chain = scorer.score_chain([
            "C:\\Program Files\\Microsoft Office\\winword.exe",
            "C:\\Windows\\System32\\cmd.exe",
            "C:\\Windows\\System32\\powershell.exe",
        ])
        assert macro_chain.is_anomalous is True
        assert macro_chain.rarity_score == 95.0  # 85.0 + 10.0 multi-hop bonus

        # explorer.exe -> rundll32.exe
        rundll = scorer.score_pair("explorer.exe", "rundll32.exe")
        assert rundll.is_anomalous is True
        assert rundll.rarity_score == 70.0

        # Benign: explorer.exe -> chrome.exe
        benign = scorer.score_pair("explorer.exe", "chrome.exe")
        assert benign.is_anomalous is False
        assert benign.rarity_score == 0.0
