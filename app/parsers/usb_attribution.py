"""
External Storage & USB Attribution Parser
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)

Parses SYSTEM\\CurrentControlSet\\Enum\\USBSTOR and SYSTEM\\MountedDevices
to extract vendor IDs, product names, serial numbers, drive letters, and
first/last connection timestamps of removable drives.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from .base import BaseParser, NormalizedEvent

_USBSTOR_RE = re.compile(
    r"Disk&Ven_([^&]*)&Prod_([^&]*)&Rev_([^\\]+)\\([^\\&]+)",
    re.IGNORECASE,
)


def parse_usbstor_key(key_path: str) -> Optional[Tuple[str, str, str, str]]:
    """
    Extracts (vendor, product, revision, serial_number) from a USBSTOR key path.
    Example: 'ControlSet001\\Enum\\USBSTOR\\Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00\\4C5300012345&0'
    """
    m = _USBSTOR_RE.search(key_path)
    if not m:
        return None
    vendor, product, rev, serial = m.groups()
    return vendor.strip(), product.strip(), rev.strip(), serial.strip()


@dataclass(frozen=True)
class USBDeviceEntry:
    """Parsed USBSTOR removable storage device record."""
    vendor: str
    product: str
    revision: str
    serial_number: str
    friendly_name: Optional[str] = None
    drive_letter: Optional[str] = None
    first_connected_utc: Optional[str] = None
    last_connected_utc: Optional[str] = None


@dataclass(frozen=True)
class MountedDeviceEntry:
    """Parsed SYSTEM\\MountedDevices entry."""
    dos_device_name: str            # e.g., "\\DosDevices\\E:" or "\\??\\Volume{...}"
    raw_signature_or_id: str
