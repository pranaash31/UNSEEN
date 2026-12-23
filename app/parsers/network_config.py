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
