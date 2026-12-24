"""
Multi-Type IOC Correlation Engine
Subsystem 4: Offline Threat Intelligence & IOC Matching Engine (SIH1744 / NIA)

Cross-references extracted hashes (MD5/SHA1/SHA-256), IPv4/IPv6 addresses,
domains, URLs, mutexes, and email addresses against an indexed local SQLite
threat database (ThreatFox, MalwareBazaar, AlienVault OTX, agency watchlists).
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Union

from app.parsers.base import NormalizedEvent


class IOCType(str, Enum):
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    MUTEX = "mutex"
    EMAIL = "email"


@dataclass(frozen=True)
class IOCRecord:
    """Threat intelligence indicator stored in the local SQLite database."""
    ioc_type: str
    value: str
    threat_family: str
    source_feed: str                # ThreatFox | MalwareBazaar | AlienVault_OTX | NIA_Watchlist
    confidence: float = 90.0
    severity: str = "high"


@dataclass(frozen=True)
class IOCMatch:
    """Matched IOC hit from correlation."""
    ioc_type: str
    value: str
    threat_family: str
    source_feed: str
    confidence: float
    severity: str
    artifact_context: str = ""


_SEVERITY_SCORES: Dict[str, float] = {
    "critical": 95.0,
    "high": 80.0,
    "medium": 55.0,
    "low": 25.0,
}


class IOCCorrelator:
    """
    Offline indexed SQLite IOC correlation engine.
    Supports MD5, SHA-1, SHA-256, IPv4, IPv6, domains, URLs, mutexes, and emails.
    """

    def __init__(self, db_path: Union[str, Path] = ":memory:"):
        self.db_path = str(db_path)
        self._conn = sqlite3.connect(self.db_path)
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ioc_indicators (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ioc_type TEXT NOT NULL,
                value_lower TEXT NOT NULL,
                threat_family TEXT NOT NULL,
                source_feed TEXT NOT NULL,
                confidence REAL NOT NULL,
                severity TEXT NOT NULL,
                UNIQUE(ioc_type, value_lower)
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ioc_lookup ON ioc_indicators (ioc_type, value_lower)"
        )
        self._conn.commit()

    def ingest_iocs(self, records: Iterable[IOCRecord]) -> int:
        """Bulk-inserts threat intelligence indicators into the indexed SQLite DB."""
        rows = [
            (
                r.ioc_type.lower(),
                r.value.strip().lower(),
                r.threat_family,
                r.source_feed,
                r.confidence,
                r.severity.lower(),
            )
            for r in records
        ]
        self._conn.executemany(
            """
            INSERT OR REPLACE INTO ioc_indicators
            (ioc_type, value_lower, threat_family, source_feed, confidence, severity)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        self._conn.commit()
        return len(rows)

    def lookup(self, ioc_type: Union[IOCType, str], value: str, context: str = "") -> Optional[IOCMatch]:
        """Performs an indexed O(log N) lookup for a single indicator."""
        t_str = ioc_type.value if isinstance(ioc_type, IOCType) else str(ioc_type).lower()
        v_clean = value.strip().lower()
        row = self._conn.execute(
            """
            SELECT ioc_type, value_lower, threat_family, source_feed, confidence, severity
            FROM ioc_indicators
            WHERE ioc_type = ? AND value_lower = ?
            """,
            (t_str, v_clean),
        ).fetchone()

        if not row:
            return None

        return IOCMatch(
            ioc_type=row[0],
            value=row[1],
            threat_family=row[2],
            source_feed=row[3],
            confidence=float(row[4]),
            severity=row[5],
            artifact_context=context,
        )

    def correlate_indicators(self, indicators: List[tuple[Union[IOCType, str], str, str]]) -> List[IOCMatch]:
        """Correlates a batch of (ioc_type, value, artifact_context) tuples."""
        matches: List[IOCMatch] = []
        for ioc_type, val, ctx in indicators:
            m = self.lookup(ioc_type, val, context=ctx)
            if m is not None:
                matches.append(m)
        return matches

    def to_normalized_events(self, matches: List[IOCMatch], timestamp_utc: str = "") -> List[NormalizedEvent]:
        return [
            NormalizedEvent(
                timestamp_utc=timestamp_utc,
                source_artifact=f"ThreatIntel:{m.source_feed}",
                event_type=f"IOC_MATCH_{m.ioc_type.upper()}",
                description=f"[{m.severity.upper()}] {m.threat_family} ({m.ioc_type}: {m.value}) via {m.source_feed}",
                file_path=m.artifact_context or m.value,
                suspicion_score=_SEVERITY_SCORES.get(m.severity, 80.0),
                metadata={
                    "ioc_type": m.ioc_type,
                    "value": m.value,
                    "threat_family": m.threat_family,
                    "source_feed": m.source_feed,
                    "confidence": m.confidence,
                },
            )
            for m in matches
        ]

    def close(self) -> None:
        self._conn.close()
