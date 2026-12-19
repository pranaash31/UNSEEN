"""
Unit Tests for User Activity & Account Profiling Parsers
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)
"""

import pytest

from app.parsers.account_profiling import AccountProfilingParser, rot13_decode


class TestAccountProfiling:
    """Verifies SAM RIDs, UserAssist ROT13 decoding, TypedPaths, and RecentDocs."""

    def test_sam_userassist_typedpaths_recentdocs(self):
        parser = AccountProfilingParser()

        sam = parser.parse_sam_accounts([
            {
                "rid": 1001,
                "username": "suspect_admin",
                "password_last_set_utc": "2026-10-01T12:00:00Z",
                "last_login_utc": "2026-11-26T20:00:00Z",
                "login_count": 42,
            }
        ])
        assert sam[0].rid == 1001
        assert sam[0].login_count == 42

        encoded_cmd = rot13_decode("C:\\Windows\\System32\\cmd.exe")
        ua = parser.parse_userassist([
            {"encoded_name": encoded_cmd, "run_count": 15, "last_executed_utc": "2026-11-26T20:05:00Z"}
        ])
        assert ua[0].decoded_name == "C:\\Windows\\System32\\cmd.exe"
        assert ua[0].run_count == 15

        tp = parser.parse_typed_paths([
            {"value_name": "url1", "typed_path": "C:\\Users\\suspect\\Desktop\\payloads", "last_write_utc": "2026-11-26T20:10:00Z"}
        ])
        assert tp[0].typed_path == "C:\\Users\\suspect\\Desktop\\payloads"

        rd = parser.parse_recent_docs([
            {"extension": ".pdf", "document_name": "blueprint.pdf", "last_write_utc": "2026-11-26T20:15:00Z"}
        ])
        assert rd[0].document_name == "blueprint.pdf"

        events = parser.to_normalized_events(sam_accounts=sam, userassist=ua, typed_paths=tp, recent_docs=rd)
        assert len(events) == 4
        assert {e.event_type for e in events} == {
            "SAM_ACCOUNT_PROFILE",
            "USERASSIST_EXECUTION",
            "EXPLORER_TYPED_PATH",
            "RECENT_DOC_OPENED",
        }
