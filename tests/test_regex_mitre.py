"""
Unit Tests for RegexHunter & MITRE ATT&CK Auto-Tagging
Subsystem 4: Offline Threat Intelligence & IOC Matching Engine (SIH1744 / NIA)
"""

import pytest

from app.intel.mitre_mapper import MitreTagger
from app.intel.regex_hunter import RegexHunter


class TestRegexHunterAndMitreTagger:
    """Verifies regex artifact hunting and MITRE ATT&CK auto-tagging."""

    def test_regex_hunter_extracts_all_categories(self):
        cluster = (
            b"Send BTC to 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa or "
            b"visit http://darkmarketxyzabc.onion and join https://t.me/+AbCdEf12345 "
            b"IMEI: 356938035643809 PAN: ABCDE1234F UPI: suspect@oksbi"
        )
        hunter = RegexHunter()
        hits = hunter.scan_bytes(cluster, source_name="unallocated_cluster_42")
        names = {h.pattern_name for h in hits}
        assert "CRYPTO_BTC" in names
        assert "ONION_URL" in names
        assert "TELEGRAM_INVITE" in names
        assert "IMEI_OR_IMSI" in names
        assert "INDIAN_PAN" in names
        assert "INDIAN_UPI" in names

        events = hunter.to_normalized_events(hits, timestamp_utc="2026-12-03T00:00:00Z")
        assert len(events) == len(hits)

    def test_mitre_auto_tagging(self):
        tagger = MitreTagger()
        ps_tags = tagger.tag_finding("Suspicious Encoded PowerShell Execution (4104)")
        assert any(t.label == "TA0002 Execution / T1059.001 PowerShell" for t in ps_tags)

        ifeo_tags = tagger.tag_finding("Image File Execution Options Debugger", category="IFEO")
        assert any(t.technique_id == "T1546.012" for t in ifeo_tags)

        enriched = tagger.enrich_metadata({"rule": "Ransomware"}, "YOUR FILES ARE ENCRYPTED", category="Ransomware")
        assert "TA0040 Impact / T1486 Data Encrypted for Impact" in enriched["mitre_attack"]
