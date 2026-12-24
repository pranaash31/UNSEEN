"""
Unit Tests for Multi-Type IOC Correlation Engine
Subsystem 4: Offline Threat Intelligence & IOC Matching Engine (SIH1744 / NIA)
"""

import pytest

from app.intel.ioc_correlator import IOCCorrelator, IOCRecord, IOCType


class TestIOCCorrelator:
    """Verifies offline SQLite IOC ingestion and multi-type correlation."""

    def test_ingest_and_correlate_all_ioc_types(self, tmp_path):
        db_path = tmp_path / "threat_intel.sqlite"
        correlator = IOCCorrelator(db_path=db_path)

        count = correlator.ingest_iocs([
            IOCRecord(IOCType.SHA256.value, "a" * 64, "CobaltStrike", "ThreatFox", 95.0, "critical"),
            IOCRecord(IOCType.MD5.value, "d41d8cd98f00b204e9800998ecf8427e", "AsyncRAT", "MalwareBazaar", 90.0, "high"),
            IOCRecord(IOCType.IPV4.value, "198.51.100.44", "C2_Beacon", "AlienVault_OTX", 85.0, "high"),
            IOCRecord(IOCType.DOMAIN.value, "evil-c2.example.org", "APT_C2", "NIA_Watchlist", 100.0, "critical"),
            IOCRecord(IOCType.MUTEX.value, "Global\\TerrorRatMutex", "CustomRAT", "NIA_Watchlist", 95.0, "critical"),
            IOCRecord(IOCType.EMAIL.value, "handler@darkmail.org", "TerrorFin", "NIA_Watchlist", 90.0, "high"),
        ])
        assert count == 6

        matches = correlator.correlate_indicators([
            (IOCType.SHA256, "A" * 64, "C:\\Temp\\beacon.exe"),  # Case-insensitive
            (IOCType.IPV4, "198.51.100.44", "SRUDB.dat"),
            (IOCType.DOMAIN, "benign.google.com", "Chrome History"),
            (IOCType.MUTEX, "Global\\TerrorRatMutex", "MemoryDump"),
        ])
        assert len(matches) == 3
        assert matches[0].threat_family == "CobaltStrike"
        assert matches[1].source_feed == "AlienVault_OTX"
        assert matches[2].ioc_type == "mutex"

        events = correlator.to_normalized_events(matches, timestamp_utc="2026-12-02T00:00:00Z")
        assert len(events) == 3
        assert events[0].suspicion_score == 95.0
        correlator.close()
