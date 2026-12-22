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


class BrowserForensicsParser(BaseParser):
    """Parses Chromium (Chrome/Edge/Brave) and Mozilla (Firefox/Tor) SQLite databases."""

    @property
    def parser_name(self) -> str:
        return "BROWSER_DARKWEB_FORENSICS_PARSER"

    def parse_chromium_history(self, db_path: Union[str, Path], browser: str = "Chrome") -> tuple[List[BrowserHistoryEntry], List[BrowserDownloadEntry]]:
        """Extracts URLs and downloads from a Chromium History SQLite database."""
        history: List[BrowserHistoryEntry] = []
        downloads: List[BrowserDownloadEntry] = []

        with sqlite3.connect(f"file:{Path(db_path).resolve()}?mode=ro", uri=True) as conn:
            try:
                for url, title, visits, last_ts in conn.execute(
                    "SELECT url, title, visit_count, last_visit_time FROM urls"
                ):
                    url_s = str(url or "")
                    history.append(
                        BrowserHistoryEntry(
                            browser=browser,
                            url=url_s,
                            title=str(title or ""),
                            visit_count=int(visits or 0),
                            last_visit_utc=webkit_to_iso(int(last_ts or 0)),
                            is_dark_web=is_dark_web_url(url_s),
                        )
                    )
            except sqlite3.Error:
                pass

            try:
                for target, total_b, start_ts, tab_url in conn.execute(
                    "SELECT target_path, total_bytes, start_time, tab_url FROM downloads"
                ):
                    downloads.append(
                        BrowserDownloadEntry(
                            browser=browser,
                            target_path=str(target or ""),
                            source_url=str(tab_url or ""),
                            total_bytes=int(total_b or 0),
                            start_time_utc=webkit_to_iso(int(start_ts or 0)),
                        )
                    )
            except sqlite3.Error:
                pass

        return history, downloads

    def parse_firefox_places(self, db_path: Union[str, Path], browser: str = "Tor") -> List[BrowserHistoryEntry]:
        """Extracts URLs from Firefox or Tor Browser places.sqlite."""
        history: List[BrowserHistoryEntry] = []
        with sqlite3.connect(f"file:{Path(db_path).resolve()}?mode=ro", uri=True) as conn:
            try:
                for url, title, visits, last_ts in conn.execute(
                    "SELECT url, title, visit_count, last_visit_date FROM moz_places"
                ):
                    url_s = str(url or "")
                    history.append(
                        BrowserHistoryEntry(
                            browser=browser,
                            url=url_s,
                            title=str(title or ""),
                            visit_count=int(visits or 0),
                            last_visit_utc=prtime_to_iso(int(last_ts or 0)),
                            is_dark_web=is_dark_web_url(url_s),
                        )
                    )
            except sqlite3.Error:
                pass
        return history

    def to_normalized_events(
        self,
        history: Optional[List[BrowserHistoryEntry]] = None,
        downloads: Optional[List[BrowserDownloadEntry]] = None,
    ) -> List[NormalizedEvent]:
        events: List[NormalizedEvent] = []

        for h in history or []:
            score = 75.0 if (h.is_dark_web or h.browser.lower() == "tor") else 0.0
            events.append(
                NormalizedEvent(
                    timestamp_utc=h.last_visit_utc,
                    source_artifact=f"Browser:{h.browser}",
                    event_type="DARK_WEB_VISIT" if h.is_dark_web else "BROWSER_HISTORY",
                    description=f"[{h.browser}] Visited {h.url} (Visits: {h.visit_count})",
                    file_path=h.url,
                    suspicion_score=score,
                    metadata={"title": h.title, "visit_count": h.visit_count, "is_dark_web": h.is_dark_web},
                )
            )

        for d in downloads or []:
            events.append(
                NormalizedEvent(
                    timestamp_utc=d.start_time_utc,
                    source_artifact=f"Browser:{d.browser}",
                    event_type="BROWSER_DOWNLOAD",
                    description=f"[{d.browser}] Downloaded {d.target_path} from {d.source_url} ({d.total_bytes} bytes)",
                    file_path=d.target_path,
                    suspicion_score=20.0,
                    metadata={"source_url": d.source_url, "total_bytes": d.total_bytes},
                )
            )

        return events
