"""
Unit Tests for Browser & Dark-Web Forensics Parser
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)
"""

import sqlite3
from pathlib import Path

import pytest

from app.parsers.browser_forensics import BrowserForensicsParser, is_dark_web_url


class TestBrowserForensics:
    """Verifies Chromium History/Downloads and Tor/Firefox places.sqlite parsing."""

    def test_chromium_history_and_downloads(self, tmp_path):
        db_path = tmp_path / "History"
        with sqlite3.connect(db_path) as conn:
            conn.execute("CREATE TABLE urls (url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER)")
            conn.execute("CREATE TABLE downloads (target_path TEXT, total_bytes INTEGER, start_time INTEGER, tab_url TEXT)")
            conn.execute("INSERT INTO urls VALUES ('https://example.com', 'Example', 3, 13370000000000000)")
            conn.execute("INSERT INTO downloads VALUES ('C:\\\\Users\\\\suspect\\\\Downloads\\\\tor.exe', 95000000, 13370000000000000, 'https://torproject.org')")
            conn.commit()

        parser = BrowserForensicsParser()
        hist, dls = parser.parse_chromium_history(db_path, browser="Chrome")
        assert len(hist) == 1
        assert hist[0].url == "https://example.com"
        assert hist[0].is_dark_web is False
        assert len(dls) == 1
        assert dls[0].total_bytes == 95000000

        events = parser.to_normalized_events(history=hist, downloads=dls)
        assert len(events) == 2
        assert events[1].event_type == "BROWSER_DOWNLOAD"

    def test_tor_dark_web_onion_detection(self, tmp_path):
        db_path = tmp_path / "places.sqlite"
        with sqlite3.connect(db_path) as conn:
            conn.execute("CREATE TABLE moz_places (url TEXT, title TEXT, visit_count INTEGER, last_visit_date INTEGER)")
            conn.execute("INSERT INTO moz_places VALUES ('http://darkmarketxyz123.onion/weapons', 'Hidden Market', 5, 1732000000000000)")
            conn.commit()

        parser = BrowserForensicsParser()
        hist = parser.parse_firefox_places(db_path, browser="Tor")
        assert len(hist) == 1
        assert hist[0].is_dark_web is True
        assert is_dark_web_url(hist[0].url) is True

        events = parser.to_normalized_events(history=hist)
        assert len(events) == 1
        assert events[0].event_type == "DARK_WEB_VISIT"
        assert events[0].suspicion_score == 75.0
