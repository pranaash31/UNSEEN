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


class USBAttributionParser(BaseParser):
    """Correlates USBSTOR and MountedDevices registry records for external storage attribution."""

    @property
    def parser_name(self) -> str:
        return "WINDOWS_USB_ATTRIBUTION_PARSER"

    def parse_records(
        self,
        usbstor_records: List[Dict[str, Any]],
        mounted_records: Optional[List[Dict[str, Any]]] = None,
    ) -> List[USBDeviceEntry]:
        """Parses USBSTOR records and correlates drive letters from MountedDevices."""
        mounted_map: Dict[str, str] = {}
        if mounted_records:
            for mrec in mounted_records:
                name = str(mrec.get("dos_device_name") or "")
                sig = str(mrec.get("raw_signature_or_id") or "")
                if "\\DosDevices\\" in name and sig:
                    drive = name.split("\\DosDevices\\", 1)[1]
                    mounted_map[sig.lower()] = drive

        devices: List[USBDeviceEntry] = []
        for rec in usbstor_records:
            key_path = str(rec.get("key_path") or "")
            parsed = parse_usbstor_key(key_path)
            if parsed:
                vendor, product, rev, serial = parsed
            else:
                vendor = str(rec.get("vendor") or "Unknown")
                product = str(rec.get("product") or "Unknown")
                rev = str(rec.get("revision") or "")
                serial = str(rec.get("serial_number") or "Unknown")

            drive_letter = rec.get("drive_letter")
            if not drive_letter:
                for sig_lower, drv in mounted_map.items():
                    if serial.lower() in sig_lower:
                        drive_letter = drv
                        break

            devices.append(
                USBDeviceEntry(
                    vendor=vendor,
                    product=product,
                    revision=rev,
                    serial_number=serial,
                    friendly_name=rec.get("friendly_name"),
                    drive_letter=drive_letter,
                    first_connected_utc=rec.get("first_connected_utc"),
                    last_connected_utc=rec.get("last_connected_utc"),
                )
            )
        return devices

    def to_normalized_events(self, devices: List[USBDeviceEntry]) -> List[NormalizedEvent]:
        events: List[NormalizedEvent] = []
        for dev in devices:
            ts = dev.last_connected_utc or dev.first_connected_utc or ""
            drv_info = f" ({dev.drive_letter})" if dev.drive_letter else ""
            events.append(
                NormalizedEvent(
                    timestamp_utc=ts,
                    source_artifact="Registry:USBSTOR",
                    event_type="USB_STORAGE_CONNECTED",
                    description=f"USB {dev.vendor} {dev.product} [S/N: {dev.serial_number}]{drv_info}",
                    file_path=dev.drive_letter,
                    suspicion_score=20.0,
                    metadata={
                        "vendor": dev.vendor,
                        "product": dev.product,
                        "revision": dev.revision,
                        "serial_number": dev.serial_number,
                        "drive_letter": dev.drive_letter,
                        "first_connected_utc": dev.first_connected_utc,
                        "last_connected_utc": dev.last_connected_utc,
                    },
                )
            )
        return events
