"""
Unit Tests for External Storage & USB Attribution Parser
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)
"""

import pytest

from app.parsers.usb_attribution import USBAttributionParser, parse_usbstor_key


class TestUSBAttribution:
    """Verifies USBSTOR parsing and MountedDevices drive-letter correlation."""

    def test_parse_usbstor_key(self):
        key = "ControlSet001\\Enum\\USBSTOR\\Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00\\4C5300012345&0"
        parsed = parse_usbstor_key(key)
        assert parsed == ("SanDisk", "Ultra", "1.00", "4C5300012345")

    def test_usbstor_and_mounted_devices_correlation(self):
        usbstor = [
            {
                "key_path": "ControlSet001\\Enum\\USBSTOR\\Disk&Ven_Kingston&Prod_DataTraveler&Rev_PMAP\\001CC0EC3456&0",
                "friendly_name": "Kingston DataTraveler 3.0",
                "first_connected_utc": "2026-11-26T09:00:00Z",
                "last_connected_utc": "2026-11-26T14:30:00Z",
            }
        ]
        mounted = [
            {
                "dos_device_name": "\\DosDevices\\F:",
                "raw_signature_or_id": "_??_USBSTOR#Disk&Ven_Kingston&Prod_DataTraveler&Rev_PMAP#001CC0EC3456&0",
            }
        ]

        parser = USBAttributionParser()
        devices = parser.parse_records(usbstor, mounted_records=mounted)
        assert len(devices) == 1
        dev = devices[0]
        assert dev.vendor == "Kingston"
        assert dev.product == "DataTraveler"
        assert dev.serial_number == "001CC0EC3456"
        assert dev.drive_letter == "F:"
        assert dev.first_connected_utc == "2026-11-26T09:00:00Z"
        assert dev.last_connected_utc == "2026-11-26T14:30:00Z"

        events = parser.to_normalized_events(devices)
        assert len(events) == 1
        assert events[0].event_type == "USB_STORAGE_CONNECTED"
        assert "(F:)" in events[0].description
