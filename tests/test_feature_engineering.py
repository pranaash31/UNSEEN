"""
Unit Tests for Domain-Specific Forensic Feature Engineering
Subsystem 5: AI/ML Anomaly Detection, Scoring & Recommendation Engine (SIH1744 / NIA)
"""

import os

import pytest

from app.ml.feature_engineering import ForensicFeatureExtractor, shannon_entropy


class TestForensicFeatureEngineering:
    """Verifies Shannon entropy calculation and packed/obfuscated detection."""

    def test_shannon_entropy_bounds(self):
        assert shannon_entropy(b"") == 0.0
        assert shannon_entropy(b"\x00" * 1024) == 0.0
        random_bytes = os.urandom(4096)
        assert shannon_entropy(random_bytes) > 7.8

    def test_assess_binary_and_cmdline(self):
        extractor = ForensicFeatureExtractor()

        # Packed/encrypted binary
        packed = extractor.assess_binary(os.urandom(2048), target_name="implant.exe")
        assert packed.is_high_entropy is True
        assert packed.classification == "PACKED_OR_ENCRYPTED"

        # Normal text binary
        normal = extractor.assess_binary(b"AAAA" * 500, target_name="readme.txt")
        assert normal.is_high_entropy is False
        assert normal.classification == "NORMAL"

        # Base64-obfuscated PowerShell command
        obf_cmd = "powershell.exe -nop -w hidden -enc JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAEkATwAuAE0AZQBtAG8AcgB5AFMAdAByAGUAYQBtAA=="
        cmd_res = extractor.assess_command_line(obf_cmd, target_name="PID:4412")
        assert cmd_res.is_high_entropy is True
        assert cmd_res.classification == "OBFUSCATED_CMD"

        vec = extractor.extract_feature_vector(cmdline=obf_cmd, is_off_hours=True, has_suspicious_parent=True)
        assert vec["is_off_hours"] == 1.0
        assert vec["has_suspicious_parent"] == 1.0
        assert vec["cmdline_entropy"] >= 4.5
