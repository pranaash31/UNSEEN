"""
Windows User Activity & Account Profiling Parsers
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)

Extracts SAM user RIDs and password last-set timestamps, UserAssist
ROT13-decoded execution counters, TypedPaths, and RecentDocs.
"""

from __future__ import annotations

import codecs
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from .base import BaseParser, NormalizedEvent


def rot13_decode(text: str) -> str:
    """Decodes ROT13-obfuscated Windows UserAssist registry value names."""
    return codecs.decode(text, "rot_13")


@dataclass(frozen=True)
class SAMAccountEntry:
    """Parsed SAM local user account record."""
    rid: int
    username: str
    password_last_set_utc: Optional[str] = None
    last_login_utc: Optional[str] = None
    login_count: int = 0
    is_disabled: bool = False


@dataclass(frozen=True)
class UserAssistEntry:
    """Parsed NTUSER.DAT UserAssist ROT13-decoded execution entry."""
    decoded_name: str
    encoded_name: str
    run_count: int
    focus_count: int = 0
    last_executed_utc: Optional[str] = None


@dataclass(frozen=True)
class TypedPathEntry:
    """Parsed NTUSER.DAT Explorer TypedPaths entry."""
    value_name: str
    typed_path: str
    last_write_utc: Optional[str] = None


@dataclass(frozen=True)
class RecentDocEntry:
    """Parsed NTUSER.DAT RecentDocs entry."""
    extension: str
    document_name: str
    last_write_utc: Optional[str] = None


class AccountProfilingParser(BaseParser):
    """Parses SAM, UserAssist (ROT13), TypedPaths, and RecentDocs registry artifacts."""

    @property
    def parser_name(self) -> str:
        return "WINDOWS_ACCOUNT_PROFILING_PARSER"

    def parse_sam_accounts(self, raw_accounts: List[Dict[str, Any]]) -> List[SAMAccountEntry]:
        return [
            SAMAccountEntry(
                rid=int(rec.get("rid") or 0),
                username=str(rec.get("username") or ""),
                password_last_set_utc=rec.get("password_last_set_utc"),
                last_login_utc=rec.get("last_login_utc"),
                login_count=int(rec.get("login_count") or 0),
                is_disabled=bool(rec.get("is_disabled", False)),
            )
            for rec in raw_accounts
        ]

    def parse_userassist(self, raw_entries: List[Dict[str, Any]]) -> List[UserAssistEntry]:
        results: List[UserAssistEntry] = []
        for rec in raw_entries:
            encoded = str(rec.get("encoded_name") or rec.get("value_name") or "")
            decoded = rot13_decode(encoded) if encoded else str(rec.get("decoded_name") or "")
            results.append(
                UserAssistEntry(
                    decoded_name=decoded,
                    encoded_name=encoded,
                    run_count=int(rec.get("run_count") or 0),
                    focus_count=int(rec.get("focus_count") or 0),
                    last_executed_utc=rec.get("last_executed_utc"),
                )
            )
        return results

    def parse_typed_paths(self, raw_entries: List[Dict[str, Any]]) -> List[TypedPathEntry]:
        return [
            TypedPathEntry(
                value_name=str(rec.get("value_name") or ""),
                typed_path=str(rec.get("typed_path") or rec.get("value_data") or ""),
                last_write_utc=rec.get("last_write_utc"),
            )
            for rec in raw_entries
        ]

    def parse_recent_docs(self, raw_entries: List[Dict[str, Any]]) -> List[RecentDocEntry]:
        return [
            RecentDocEntry(
                extension=str(rec.get("extension") or "*"),
                document_name=str(rec.get("document_name") or ""),
                last_write_utc=rec.get("last_write_utc"),
            )
            for rec in raw_entries
        ]

    def to_normalized_events(
        self,
        sam_accounts: Optional[List[SAMAccountEntry]] = None,
        userassist: Optional[List[UserAssistEntry]] = None,
        typed_paths: Optional[List[TypedPathEntry]] = None,
        recent_docs: Optional[List[RecentDocEntry]] = None,
    ) -> List[NormalizedEvent]:
        events: List[NormalizedEvent] = []

        for acc in sam_accounts or []:
            ts = acc.last_login_utc or acc.password_last_set_utc or ""
            events.append(
                NormalizedEvent(
                    timestamp_utc=ts,
                    source_artifact="Registry:SAM",
                    event_type="SAM_ACCOUNT_PROFILE",
                    description=f"User {acc.username} (RID: {acc.rid}, Logins: {acc.login_count})",
                    file_path=acc.username,
                    suspicion_score=0.0,
                    metadata={"rid": acc.rid, "is_disabled": acc.is_disabled},
                )
            )

        for ua in userassist or []:
            events.append(
                NormalizedEvent(
                    timestamp_utc=ua.last_executed_utc or "",
                    source_artifact="Registry:UserAssist",
                    event_type="USERASSIST_EXECUTION",
                    description=f"UserAssist: {ua.decoded_name} (Runs: {ua.run_count})",
                    file_path=ua.decoded_name,
                    suspicion_score=0.0,
                    metadata={"run_count": ua.run_count, "focus_count": ua.focus_count},
                )
            )

        for tp in typed_paths or []:
            events.append(
                NormalizedEvent(
                    timestamp_utc=tp.last_write_utc or "",
                    source_artifact="Registry:TypedPaths",
                    event_type="EXPLORER_TYPED_PATH",
                    description=f"TypedPath ({tp.value_name}): {tp.typed_path}",
                    file_path=tp.typed_path,
                    suspicion_score=0.0,
                )
            )

        for rd in recent_docs or []:
            events.append(
                NormalizedEvent(
                    timestamp_utc=rd.last_write_utc or "",
                    source_artifact="Registry:RecentDocs",
                    event_type="RECENT_DOC_OPENED",
                    description=f"RecentDoc ({rd.extension}): {rd.document_name}",
                    file_path=rd.document_name,
                    suspicion_score=0.0,
                )
            )

        return events
