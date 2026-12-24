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
