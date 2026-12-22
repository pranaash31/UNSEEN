"""
Unit Tests for System Resource Usage Monitor (SRUDB.dat) Parser
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)
"""

import pytest

from app.parsers.network_srum import SrumParser


class TestSrumParser:
    """Verifies SRUDB.dat network usage parsing, aggregation, and exfiltration spike alerts."""

    def test_srum_exfiltration_spike_and_aggregation(self):
        parser = SrumParser(exfiltration_threshold_bytes=10 * 1024 * 1024)  # 10 MB threshold
        records = [
            {
                "TimeStamp": "2026-11-28T02:00:00Z",
                "AppId": "C:\\Windows\\System32\\svchost.exe",
                "UserId": "S-1-5-18",
                "BytesSent": 2048,
                "BytesRecvd": 10240,
            },
            {
                "TimeStamp": "2026-11-28T02:15:00Z",
                "AppId": "C:\\Temp\\rclone.exe",
                "UserId": "S-1-5-21-1001",
                "BytesSent": 150 * 1024 * 1024,  # 150 MB exfiltration spike
                "BytesRecvd": 4096,
            },
            {
                "TimeStamp": "2026-11-28T02:20:00Z",
                "AppId": "C:\\Temp\\rclone.exe",
                "UserId": "S-1-5-21-1001",
                "BytesSent": 5 * 1024 * 1024,
                "BytesRecvd": 1024,
            },
        ]

        entries = parser.parse_records(records)
        assert len(entries) == 3
        assert entries[0].is_exfiltration_spike is False
        assert entries[1].is_exfiltration_spike is True

        totals = parser.aggregate_by_executable(entries)
        assert totals["C:\\Temp\\rclone.exe"]["bytes_sent"] == 155 * 1024 * 1024

        events = parser.to_normalized_events(entries)
        assert events[1].event_type == "EXFILTRATION_SPIKE"
        assert events[1].suspicion_score == 85.0
