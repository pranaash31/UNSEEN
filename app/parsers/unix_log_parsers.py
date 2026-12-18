"""
Linux & macOS Log Parsers (auth.log, syslog, bash_history, zsh_history, macOS Unified Logs)
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .base import BaseParser, NormalizedEvent

_SYSLOG_RE = re.compile(
    r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+(\S+)\s+([^:\[]+)(?:\[(\d+)\])?:\s*(.*)$"
)
_ZSH_EXT_RE = re.compile(r"^:\s*(\d+):\d+;(.*)$")


@dataclass(frozen=True)
class UnixLogEntry:
    """Normalized Linux/macOS log or shell history entry."""
    source: str                     # "auth.log" | "syslog" | "bash_history" | "zsh_history" | "macos_unified"
    timestamp_utc: str
    host: Optional[str]
    process: Optional[str]
    message: str
    suspicion_score: float = 0.0
    metadata: Dict[str, Any] = field(default_factory=dict)


class SyslogAuthParser(BaseParser):
    """Parses Linux auth.log and syslog files, flagging failed SSH/sudo attempts."""

    @property
    def parser_name(self) -> str:
        return "LINUX_SYSLOG_AUTH_PARSER"

    def parse_lines(self, text: str, source_name: str = "auth.log") -> List[UnixLogEntry]:
        entries: List[UnixLogEntry] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            m = _SYSLOG_RE.match(line)
            if not m:
                continue
            ts, host, proc, pid, msg = m.groups()
            msg_lower = msg.lower()

            score = 0.0
            if "failed password" in msg_lower or "authentication failure" in msg_lower:
                score = 45.0
            elif "sudo" in proc.lower() and ("command=" in msg_lower or "session opened" in msg_lower):
                score = 35.0
            elif "accepted publickey" in msg_lower or "accepted password" in msg_lower:
                score = 15.0

            entries.append(
                UnixLogEntry(
                    source=source_name,
                    timestamp_utc=ts,
                    host=host,
                    process=proc.strip(),
                    message=msg,
                    suspicion_score=score,
                    metadata={"pid": pid} if pid else {},
                )
            )
        return entries

    def to_normalized_events(self, entries: List[UnixLogEntry]) -> List[NormalizedEvent]:
        return [
            NormalizedEvent(
                timestamp_utc=e.timestamp_utc,
                source_artifact=e.source,
                event_type="UNIX_AUTH_OR_SYSLOG",
                description=f"[{e.process}] {e.message}",
                file_path=e.host,
                suspicion_score=e.suspicion_score,
                metadata=e.metadata,
            )
            for e in entries
        ]
