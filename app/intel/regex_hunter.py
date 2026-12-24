"""
Heuristic & Regular Expression Artifact Hunter
Subsystem 4: Offline Threat Intelligence & IOC Matching Engine (SIH1744 / NIA)

Automated regex extraction across unallocated clusters and documents for:
- Cryptocurrency wallets (Bitcoin, Monero, USDT/TRC20/ERC20)
- Onion (.onion) URLs
- Telegram / Signal invite links
- IMEI / IMSI numbers
- Indian identity & financial patterns (PAN, Aadhaar, UPI IDs)
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Pattern, Tuple

from app.parsers.base import NormalizedEvent

_REGEX_CATALOG: List[Tuple[str, str, float, Pattern[str]]] = [
    ("CRYPTO_BTC", "Cryptocurrency", 65.0, re.compile(r"\b(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{39,59})\b")),
    ("CRYPTO_XMR", "Cryptocurrency", 70.0, re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")),
    ("CRYPTO_USDT_ERC20", "Cryptocurrency", 60.0, re.compile(r"\b0x[a-fA-F0-9]{40}\b")),
    ("CRYPTO_USDT_TRC20", "Cryptocurrency", 65.0, re.compile(r"\bT[A-Za-z1-9]{33}\b")),
    ("ONION_URL", "DarkWeb", 80.0, re.compile(r"\b(?:https?://)?[a-z2-7]{16,56}\.onion\b", re.IGNORECASE)),
    ("TELEGRAM_INVITE", "Messaging", 60.0, re.compile(r"\b(?:https?://)?(?:t\.me|telegram\.me)/(?:\+|joinchat/)[A-Za-z0-9_-]+\b", re.IGNORECASE)),
    ("SIGNAL_INVITE", "Messaging", 60.0, re.compile(r"\b(?:https?://)?signal\.group/#[A-Za-z0-9_-]+\b", re.IGNORECASE)),
    ("IMEI_OR_IMSI", "Telecom", 45.0, re.compile(r"\b(?:IMEI|IMSI)\s*[:=#]?\s*(\d{15})\b", re.IGNORECASE)),
    ("INDIAN_PAN", "IndianIdentity", 55.0, re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")),
    ("INDIAN_AADHAAR", "IndianIdentity", 55.0, re.compile(r"\b[2-9]{1}[0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b")),
    ("INDIAN_UPI", "IndianFinancial", 50.0, re.compile(r"\b[a-zA-Z0-9.\-_]{2,256}@(?:okicici|oksbi|okaxis|okhdfcbank|ybl|paytm|ibl|upi)\b", re.IGNORECASE)),
]


@dataclass(frozen=True)
class RegexArtifactHit:
    pattern_name: str
    category: str
    matched_value: str
    source_name: str
    suspicion_score: float


class RegexHunter:
    """Scans raw text or unallocated binary clusters for high-value DFIR patterns."""

    def scan_text(self, text: str, source_name: str = "<cluster>") -> List[RegexArtifactHit]:
        hits: List[RegexArtifactHit] = []
        seen = set()
        for pat_name, category, score, regex in _REGEX_CATALOG:
            for m in regex.finditer(text):
                val = m.group(1) if m.lastindex else m.group(0)
                key = (pat_name, val)
                if key in seen:
                    continue
                seen.add(key)
                hits.append(
                    RegexArtifactHit(
                        pattern_name=pat_name,
                        category=category,
                        matched_value=val,
                        source_name=source_name,
                        suspicion_score=score,
                    )
                )
        return hits

    def scan_bytes(self, data: bytes, source_name: str = "<unallocated>") -> List[RegexArtifactHit]:
        decoded = data.decode("utf-8", errors="ignore")
        return self.scan_text(decoded, source_name=source_name)

    def to_normalized_events(self, hits: List[RegexArtifactHit], timestamp_utc: str = "") -> List[NormalizedEvent]:
        return [
            NormalizedEvent(
                timestamp_utc=timestamp_utc,
                source_artifact="RegexHunter",
                event_type=f"REGEX_HIT_{h.pattern_name}",
                description=f"[{h.category}] {h.pattern_name}: {h.matched_value} in {h.source_name}",
                file_path=h.source_name,
                suspicion_score=h.suspicion_score,
                metadata={"pattern_name": h.pattern_name, "category": h.category, "matched_value": h.matched_value},
            )
            for h in hits
        ]
