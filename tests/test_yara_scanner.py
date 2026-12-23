"""
Unit Tests for Compiled YARA-X Binary Scanner
Subsystem 4: Offline Threat Intelligence & IOC Matching Engine (SIH1744 / NIA)
"""

import pytest

from app.intel.yara_scanner import YaraXScanner


class TestYaraXScanner:
    """Verifies offline compiled YARA-X scanning across malware categories."""

    def test_detects_ransomware_rat_keylogger_webshell(self, tmp_path):
        scanner = YaraXScanner()

        # 1. Ransomware note
        ransom_matches = scanner.scan_bytes(b"YOUR FILES ARE ENCRYPTED! Send bitcoin to DECRYPT_FILES.", "README.txt")
        assert len(ransom_matches) == 1
        assert ransom_matches[0].category == "Ransomware"
        assert ransom_matches[0].severity == "critical"

        # 2. RAT / PowerShell payload
        rat_matches = scanner.scan_bytes(b"cmd /c powershell.exe -nop -w hidden -enc JABz", "beacon.bin")
        assert len(rat_matches) == 1
        assert rat_matches[0].category == "RAT"

        # 3. Keylogger APIs
        kl_matches = scanner.scan_bytes(b"SetWindowsHookExA ... GetAsyncKeyState", "hook.dll")
        assert len(kl_matches) == 1
        assert kl_matches[0].category == "Keylogger"

        # 4. PHP WebShell on disk
        shell_file = tmp_path / "cmd.php"
        shell_file.write_bytes(b"<?php eval($_POST['x']); ?>")
        ws_matches = scanner.scan_file(shell_file)
        assert len(ws_matches) == 1
        assert ws_matches[0].category == "WebShell"

        # 5. Clean file produces 0 matches
        assert scanner.scan_bytes(b"Normal benign document text.", "notes.txt") == []

        events = scanner.to_normalized_events(ransom_matches + ws_matches, timestamp_utc="2026-12-01T00:00:00Z")
        assert len(events) == 2
        assert events[0].suspicion_score == 95.0
