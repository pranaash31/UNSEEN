"""
Unit Tests for Network Configuration & DNS Cache Parsers
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)
"""

import pytest

from app.parsers.network_config import NetworkConfigParser, parse_hosts_file


class TestNetworkConfig:
    """Verifies Wi-Fi SSIDs, ARP tables, DHCP leases, and hosts file redirects."""

    def test_hosts_file_redirect_detection(self):
        hosts_text = (
            "# Default localhost\n"
            "127.0.0.1 localhost\n"
            "198.51.100.77 security-update.microsoft.com\n"
        )
        entries = parse_hosts_file(hosts_text)
        assert len(entries) == 2
        assert entries[0].is_suspicious_redirect is False
        assert entries[1].is_suspicious_redirect is True
        assert entries[1].hostname == "security-update.microsoft.com"

    def test_wifi_arp_dhcp_normalization(self):
        parser = NetworkConfigParser()
        wifi = parser.parse_wifi_profiles([
            {"ssid": "NIA-Guest-5G", "auth_type": "WPA2-Personal", "last_connected_utc": "2026-11-29T10:00:00Z"}
        ])
        arp = parser.parse_arp_records([
            {"ip_address": "192.168.1.1", "mac_address": "aa:bb:cc:dd:ee:ff", "entry_type": "dynamic"}
        ])
        dhcp = parser.parse_dhcp_leases([
            {"ip_address": "192.168.1.45", "subnet_mask": "255.255.255.0", "dhcp_server": "192.168.1.1", "lease_obtained_utc": "2026-11-29T10:00:05Z"}
        ])
        hosts = parse_hosts_file("10.0.0.5 c2.internal\n")

        events = parser.to_normalized_events(
            wifi_profiles=wifi,
            dhcp_leases=dhcp,
            hosts_entries=hosts,
            arp_entries=arp,
        )
        assert len(events) == 4
        assert events[2].event_type == "HOSTS_FILE_REDIRECT"
        assert events[2].suspicion_score == 60.0
