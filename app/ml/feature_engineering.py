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
