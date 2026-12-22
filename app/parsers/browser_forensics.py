"""
Browser & Dark-Web Forensics Parser
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)

Extracts history, downloads, cookies, bookmarks, and cached sessions from
Chrome, Edge, Brave (Chromium), Firefox, and Tor Browser SQLite databases.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from .base import BaseParser, NormalizedEvent

_WEBKIT_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def webkit_to_iso(microseconds: int) -> str:
    """Converts Chromium WebKit timestamp (microseconds since 1601-01-01) to ISO-8601 UTC."""
    if not microseconds or microseconds <= 0:
        return ""
    try:
        dt = _WEBKIT_EPOCH + timedelta(microseconds=microseconds)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except OverflowError:
        return ""


def prtime_to_iso(microseconds: int) -> str:
    """Converts Mozilla/Tor PRTime (microseconds since 1970-01-01) to ISO-8601 UTC."""
    if not microseconds or microseconds <= 0:
        return ""
    try:
        dt = datetime.fromtimestamp(microseconds / 1_000_000.0, tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return ""


def is_dark_web_url(url: str) -> bool:
    """Returns True if the URL targets a Tor .onion or I2P hidden service."""
    u = url.lower()
    return ".onion" in u or ".i2p" in u


@dataclass(frozen=True)
class BrowserHistoryEntry:
    browser: str                    # Chrome | Edge | Brave | Firefox | Tor
    url: str
    title: str
    visit_count: int
    last_visit_utc: str
    is_dark_web: bool = False


@dataclass(frozen=True)
class BrowserDownloadEntry:
    browser: str
    target_path: str
    source_url: str
    total_bytes: int
    start_time_utc: str


@dataclass(frozen=True)
class BrowserCookieEntry:
    browser: str
    host_key: str
    name: str
    expires_utc: str


@dataclass(frozen=True)
class BrowserBookmarkEntry:
    browser: str
    title: str
    url: str
    date_added_utc: str


@dataclass(frozen=True)
class BrowserSessionEntry:
    browser: str
    tab_url: str
    tab_title: str
    is_dark_web: bool = False
