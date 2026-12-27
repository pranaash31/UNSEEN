"""
Unit Tests for Attack Path Reconstruction (NetworkX)
Subsystem 5: AI/ML Anomaly Detection, Scoring & Recommendation Engine (SIH1744 / NIA)
"""

import pytest

from app.ml.attack_graph import AttackGraphBuilder


class TestAttackGraphReconstruction:
    """Verifies directed multi-layer attack graph and betweenness centrality."""

    def test_patient_zero_isolation_via_betweenness_centrality(self):
        builder = AttackGraphBuilder()

        # User -> winword.exe -> cmd.exe -> powershell.exe -> Registry / File / RemoteIP
        builder.add_execution_chain(
            user_account="suspect_admin",
            parent_process="winword.exe",
            child_process="cmd.exe",
        )
        builder.add_execution_chain(
            user_account="suspect_admin",
            parent_process="cmd.exe",
            child_process="powershell.exe",
            registry_key="HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
            file_path="C:\\Users\\Public\\beacon.exe",
            remote_ip="198.51.100.44",
        )

        centrality = builder.compute_betweenness_centrality()
        assert "proc:powershell.exe" in centrality
        assert centrality["proc:powershell.exe"] > 0.0

        summary = builder.isolate_patient_zero()
        assert summary.patient_zero_node == "proc:powershell.exe"
        assert summary.max_betweenness > 0.0
        assert "ip:198.51.100.44" in summary.chain_nodes
        assert "file:C:\\Users\\Public\\beacon.exe" in summary.chain_nodes
        assert summary.total_nodes == 7
        assert summary.total_edges == 7
