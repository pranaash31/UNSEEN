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
