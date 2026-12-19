"""
Unit Tests for Windows Registry Hive Forensics (Persistence Mechanisms)
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)
"""

import pytest

from app.parsers.registry_persistence import RegistryPersistenceParser


class TestRegistryPersistence:
    """Verifies auditing of Run, RunOnce, Winlogon, IFEO, AppInit_DLLs, and Services."""

    def test_audit_all_persistence_mechanisms(self):
        parser = RegistryPersistenceParser()
        records = [
            {
                "hive": "NTUSER.DAT",
                "key_path": "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                "value_name": "Updater",
                "value_data": "C:\\Users\\Suspect\\AppData\\Local\\Temp\\beacon.exe",
                "last_write_utc": "2026-11-25T08:00:00Z",
            },
            {
                "hive": "SOFTWARE",
                "key_path": "Microsoft\\Windows\\CurrentVersion\\RunOnce",
                "value_name": "Cleanup",
                "value_data": "powershell.exe -enc AAAA",
                "last_write_utc": "2026-11-25T08:05:00Z",
            },
            {
                "hive": "SOFTWARE",
                "key_path": "Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
                "value_name": "Userinit",
                "value_data": "C:\\Windows\\System32\\userinit.exe,C:\\Temp\\evil.exe",
                "last_write_utc": "2026-11-25T08:10:00Z",
            },
            {
                "hive": "SOFTWARE",
                "key_path": "Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe",
                "value_name": "Debugger",
                "value_data": "C:\\Windows\\System32\\cmd.exe",
                "last_write_utc": "2026-11-25T08:15:00Z",
            },
            {
                "hive": "SOFTWARE",
                "key_path": "Microsoft\\Windows NT\\CurrentVersion\\Windows",
                "value_name": "AppInit_DLLs",
                "value_data": "C:\\Users\\Public\\hook.dll",
                "last_write_utc": "2026-11-25T08:20:00Z",
            },
            {
                "hive": "SYSTEM",
                "key_path": "ControlSet001\\Services\\EvilSvc",
                "value_name": "ImagePath",
                "value_data": "C:\\ProgramData\\evilsvc.exe",
                "last_write_utc": "2026-11-25T08:25:00Z",
            },
        ]

        entries = parser.audit_records(records)
        assert len(entries) == 6
        categories = [e.category for e in entries]
        assert categories == ["Run", "RunOnce", "Winlogon", "IFEO", "AppInit_DLLs", "Services"]
        assert entries[0].is_suspicious_path is True
        assert entries[3].suspicion_score == 100.0  # IFEO (80) + cmd.exe (25) clamped to 100

        events = parser.to_normalized_events(entries)
        assert len(events) == 6
        assert events[0].source_artifact == "Registry:NTUSER.DAT"
