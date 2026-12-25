"""
Domain-Specific Forensic Feature Engineering
Subsystem 5: AI/ML Anomaly Detection, Scoring & Recommendation Engine (SIH1744 / NIA)

Computes byte-level Shannon entropy (0.0 to 8.0) for executables and command-line
arguments to detect packed malware, encrypted payloads, and Base64/XOR-obfuscated
PowerShell commands.
"""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass
from typing import Dict, List


def shannon_entropy(data: bytes) -> float:
    """
    Computes byte-level Shannon entropy in bits per byte (0.0 to 8.0).
    - 0.0: Completely uniform data (e.g., all zeros)
    - ~7.0 - 8.0: Packed, compressed, or encrypted payloads
    """
    if not data:
        return 0.0
    total = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return round(min(8.0, max(0.0, entropy)), 4)


def string_entropy(text: str) -> float:
    """Computes Shannon entropy over UTF-8 encoded command-line or script strings."""
    if not text:
        return 0.0
    return shannon_entropy(text.encode("utf-8", errors="replace"))


@dataclass(frozen=True)
class EntropyAssessment:
    """Result of Shannon entropy analysis on a binary or command-line string."""
    target_name: str
    entropy: float
    is_high_entropy: bool
    classification: str             # "NORMAL" | "OBFUSCATED_CMD" | "PACKED_OR_ENCRYPTED"


class ForensicFeatureExtractor:
    """Extracts domain-specific forensic features for anomaly detection & TPS scoring."""

    def __init__(
        self,
        binary_entropy_threshold: float = 7.0,
        cmdline_entropy_threshold: float = 4.5,
    ):
        self.binary_entropy_threshold = binary_entropy_threshold
        self.cmdline_entropy_threshold = cmdline_entropy_threshold

    def assess_binary(self, data: bytes, target_name: str = "<binary>") -> EntropyAssessment:
        """Evaluates executable/payload bytes for packing or encryption."""
        ent = shannon_entropy(data)
        is_high = ent >= self.binary_entropy_threshold
        return EntropyAssessment(
            target_name=target_name,
            entropy=ent,
            is_high_entropy=is_high,
            classification="PACKED_OR_ENCRYPTED" if is_high else "NORMAL",
        )

    def assess_command_line(self, cmdline: str, target_name: str = "<cmdline>") -> EntropyAssessment:
        """Evaluates command-line arguments for Base64/XOR obfuscation."""
        ent = string_entropy(cmdline)
        is_high = ent >= self.cmdline_entropy_threshold and len(cmdline) >= 32
        return EntropyAssessment(
            target_name=target_name,
            entropy=ent,
            is_high_entropy=is_high,
            classification="OBFUSCATED_CMD" if is_high else "NORMAL",
        )

    def extract_feature_vector(
        self,
        cmdline: str = "",
        payload_bytes: bytes = b"",
        is_off_hours: bool = False,
        has_suspicious_parent: bool = False,
    ) -> Dict[str, float]:
        """Builds a numeric feature dictionary for downstream ML anomaly models."""
        cmd_ent = string_entropy(cmdline)
        bin_ent = shannon_entropy(payload_bytes)
        return {
            "cmdline_entropy": cmd_ent,
            "cmdline_length": float(len(cmdline)),
            "binary_entropy": bin_ent,
            "is_off_hours": 1.0 if is_off_hours else 0.0,
            "has_suspicious_parent": 1.0 if has_suspicious_parent else 0.0,
        }
