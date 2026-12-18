"""
Unit Tests for Critical Windows Security & Sysmon Event Focus
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)
"""

import pytest

from app.parsers.critical_events import CRITICAL_EVENT_CATALOG, CriticalEventFilter


class TestCriticalEventFocus:
    """Verifies prioritization of critical Security, System, Sysmon, and PowerShell Event IDs."""

    def test_all_ten_critical_event_ids_are_classified(self):
        filt = CriticalEventFilter()
        raw_records = [
            {"EventID": 4624, "Channel": "Security", "Timestamp": "2026-11-23T01:00:00Z", "Computer": "PC-1"},
            {"EventID": 4625, "Channel": "Security", "Timestamp": "2026-11-23T01:01:00Z", "Computer": "PC-1"},
            {"EventID": 4648, "Channel": "Security", "Timestamp": "2026-11-23T01:02:00Z", "Computer": "PC-1"},
            {"EventID": 4672, "Channel": "Security", "Timestamp": "2026-11-23T01:03:00Z", "Computer": "PC-1"},
            {"EventID": 7045, "Channel": "System", "Timestamp": "2026-11-23T01:04:00Z", "Computer": "PC-1"},
            {"EventID": 4698, "Channel": "Security", "Timestamp": "2026-11-23T01:05:00Z", "Computer": "PC-1"},
            {"EventID": 4688, "Channel": "Security", "Timestamp": "2026-11-23T01:06:00Z", "Computer": "PC-1"},
            {"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "Timestamp": "2026-11-23T01:07:00Z", "Computer": "PC-1"},
            {"EventID": 3, "Channel": "Microsoft-Windows-Sysmon/Operational", "Timestamp": "2026-11-23T01:08:00Z", "Computer": "PC-1"},
            {"EventID": 4104, "Channel": "Microsoft-Windows-PowerShell/Operational", "Timestamp": "2026-11-23T01:09:00Z", "Computer": "PC-1"},
            # Non-critical noise event should be filtered out
            {"EventID": 9999, "Channel": "Application", "Timestamp": "2026-11-23T01:10:00Z", "Computer": "PC-1"},
        ]

        critical = filt.filter_events(raw_records)
        assert len(critical) == 10
        assert len(CRITICAL_EVENT_CATALOG) == 10

        events = filt.to_normalized_events(critical)
        assert len(events) == 10
        assert events[4].event_type == "SERVICE_INSTALLED"
        assert events[4].suspicion_score == 70.0
        assert events[9].event_type == "POWERSHELL_SCRIPT_BLOCK"
        assert events[9].suspicion_score == 65.0
