"""
Unit Tests for High-Speed EVTX & Sigma Rule Rust Sidecars (Hayabusa & Chainsaw)
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)
"""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from app.parsers.evtx_sidecar import (
    EvtxSidecarRunner,
    SigmaAlert,
    parse_chainsaw_json,
    parse_hayabusa_json,
)


class TestEvtxRustSidecars:
    """Verifies Hayabusa/Chainsaw JSON parsing, severity scoring, and runner execution."""

    def test_parse_hayabusa_jsonl(self):
        jsonl = json.dumps({
            "Timestamp": "2026-11-22T03:14:15Z",
            "RuleTitle": "Suspicious Encoded PowerShell Execution",
            "Level": "critical",
            "EventID": 4688,
            "Channel": "Security",
            "Computer": "WORKSTATION-01",
            "MitreTactics": ["Execution"],
            "MitreTags": ["attack.t1059.001"],
        }) + "\n"

        alerts = parse_hayabusa_json(jsonl)
        assert len(alerts) == 1
        assert alerts[0].engine == "hayabusa"
        assert alerts[0].severity == "critical"
        assert alerts[0].suspicion_score == 95.0
        assert alerts[0].event_id == 4688

        events = EvtxSidecarRunner().to_normalized_events(alerts)
        assert len(events) == 1
        assert events[0].event_type == "SIGMA_ALERT"
        assert events[0].suspicion_score == 95.0

    def test_parse_chainsaw_json(self):
        payload = json.dumps([
            {
                "name": "Service Installed with PowerShell",
                "level": "high",
                "timestamp": "2026-11-22T04:00:00Z",
                "tags": ["attack.persistence"],
                "document": {
                    "data": {
                        "Event": {
                            "System": {
                                "EventID": 7045,
                                "Channel": "System",
                                "Computer": "DC-01",
                            }
                        }
                    }
                },
            }
        ])

        alerts = parse_chainsaw_json(payload)
        assert len(alerts) == 1
        assert alerts[0].engine == "chainsaw"
        assert alerts[0].event_id == 7045
        assert alerts[0].suspicion_score == 80.0

    def test_runner_sync_with_mocked_subprocess(self, tmp_path):
        out_json = tmp_path / "hayabusa_out.json"
        out_json.write_text(
            json.dumps([{"Timestamp": "2026-11-22T05:00:00Z", "RuleTitle": "LSASS Dump", "Level": "high", "EventID": 10}]),
            encoding="utf-8",
        )

        runner = EvtxSidecarRunner(hayabusa_bin="/usr/local/bin/hayabusa")
        with patch("app.parsers.evtx_sidecar.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="")
            alerts = runner.run_sync("hayabusa", tmp_path, out_json)

        assert len(alerts) == 1
        assert alerts[0].rule_title == "LSASS Dump"
        mock_run.assert_called_once()
