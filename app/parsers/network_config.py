"""
Network Configuration & DNS Cache Parsers
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)

Recovers Wi-Fi SSID profiles (WLAN-AutoConfig), ARP tables, DHCP leases,
and Windows/Unix hosts file modifications.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from .base import BaseParser, NormalizedEvent


@dataclass(frozen=True)
class WifiProfileEntry:
    ssid: str
    auth_type: str = "WPA2-Personal"
    last_connected_utc: Optional[str] = None
    bssid: Optional[str] = None


@dataclass(frozen=True)
class ArpEntry:
    ip_address: str
    mac_address: str
    interface: Optional[str] = None
    entry_type: str = "dynamic"


@dataclass(frozen=True)
class DhcpLeaseEntry:
    ip_address: str
    subnet_mask: str
    dhcp_server: Optional[str] = None
    lease_obtained_utc: Optional[str] = None
    mac_address: Optional[str] = None


@dataclass(frozen=True)
class HostsFileEntry:
    ip_address: str
    hostname: str
    is_suspicious_redirect: bool = False


def parse_hosts_file(text: str) -> List[HostsFileEntry]:
    """Parses /etc/hosts or System32\\drivers\\etc\\hosts, flagging custom redirects."""
    entries: List[HostsFileEntry] = []
    for line in text.splitlines():
        clean = line.split("#", 1)[0].strip()
        if not clean:
            continue
        parts = clean.split()
        if len(parts) < 2:
            continue
        ip = parts[0]
        for host in parts[1:]:
            is_default = (ip in ("127.0.0.1", "::1") and host.lower() in ("localhost", "localhost.localdomain"))
            entries.append(
                HostsFileEntry(
                    ip_address=ip,
                    hostname=host,
                    is_suspicious_redirect=not is_default,
                )
            )
    return entries


class NetworkConfigParser(BaseParser):
    """Parses WLAN-AutoConfig Wi-Fi SSIDs, ARP tables, DHCP leases, and hosts files."""

    @property
    def parser_name(self) -> str:
        return "NETWORK_CONFIG_DNS_PARSER"

    def parse_wifi_profiles(self, raw_profiles: List[Dict[str, Any]]) -> List[WifiProfileEntry]:
        return [
            WifiProfileEntry(
                ssid=str(rec.get("ssid") or rec.get("SSID") or ""),
                auth_type=str(rec.get("auth_type") or "WPA2-Personal"),
                last_connected_utc=rec.get("last_connected_utc") or rec.get("timestamp_utc"),
                bssid=rec.get("bssid"),
            )
            for rec in raw_profiles
        ]

    def parse_arp_records(self, raw_arp: List[Dict[str, Any]]) -> List[ArpEntry]:
        return [
            ArpEntry(
                ip_address=str(rec.get("ip_address") or rec.get("ip") or ""),
                mac_address=str(rec.get("mac_address") or rec.get("mac") or ""),
                interface=rec.get("interface"),
                entry_type=str(rec.get("entry_type") or "dynamic"),
            )
            for rec in raw_arp
        ]

    def parse_dhcp_leases(self, raw_dhcp: List[Dict[str, Any]]) -> List[DhcpLeaseEntry]:
        return [
            DhcpLeaseEntry(
                ip_address=str(rec.get("ip_address") or ""),
                subnet_mask=str(rec.get("subnet_mask") or "255.255.255.0"),
                dhcp_server=rec.get("dhcp_server"),
                lease_obtained_utc=rec.get("lease_obtained_utc"),
                mac_address=rec.get("mac_address"),
            )
            for rec in raw_dhcp
        ]

    def to_normalized_events(
        self,
        wifi_profiles: Optional[List[WifiProfileEntry]] = None,
        dhcp_leases: Optional[List[DhcpLeaseEntry]] = None,
        hosts_entries: Optional[List[HostsFileEntry]] = None,
        arp_entries: Optional[List[ArpEntry]] = None,
    ) -> List[NormalizedEvent]:
        events: List[NormalizedEvent] = []

        for w in wifi_profiles or []:
            events.append(
                NormalizedEvent(
                    timestamp_utc=w.last_connected_utc or "",
                    source_artifact="WLAN-AutoConfig",
                    event_type="WIFI_SSID_CONNECTED",
                    description=f"Wi-Fi SSID: {w.ssid} ({w.auth_type})",
                    file_path=w.ssid,
                    suspicion_score=0.0,
                    metadata={"bssid": w.bssid, "auth_type": w.auth_type},
                )
            )

        for d in dhcp_leases or []:
            events.append(
                NormalizedEvent(
                    timestamp_utc=d.lease_obtained_utc or "",
                    source_artifact="DHCP",
                    event_type="DHCP_LEASE_OBTAINED",
                    description=f"DHCP Lease: {d.ip_address}/{d.subnet_mask} from {d.dhcp_server or 'Unknown'}",
                    file_path=d.ip_address,
                    suspicion_score=0.0,
                    metadata={"mac_address": d.mac_address, "dhcp_server": d.dhcp_server},
                )
            )

        for h in hosts_entries or []:
            events.append(
                NormalizedEvent(
                    timestamp_utc="",
                    source_artifact="hosts",
                    event_type="HOSTS_FILE_REDIRECT" if h.is_suspicious_redirect else "HOSTS_FILE_ENTRY",
                    description=f"hosts: {h.ip_address} -> {h.hostname}",
                    file_path=h.hostname,
                    suspicion_score=60.0 if h.is_suspicious_redirect else 0.0,
                    metadata={"ip_address": h.ip_address, "hostname": h.hostname},
                )
            )

        for a in arp_entries or []:
            events.append(
                NormalizedEvent(
                    timestamp_utc="",
                    source_artifact="ARP",
                    event_type="ARP_CACHE_ENTRY",
                    description=f"ARP: {a.ip_address} -> {a.mac_address} ({a.entry_type})",
                    file_path=a.ip_address,
                    suspicion_score=0.0,
                    metadata={"mac_address": a.mac_address, "interface": a.interface},
                )
            )

        return events
