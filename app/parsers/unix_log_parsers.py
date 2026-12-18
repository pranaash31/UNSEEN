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


_SUSPICIOUS_CMD_KEYWORDS = ("curl ", "wget ", "nc ", "ncat ", "chmod +x", "base64 ", "rm -rf", "python -c")


class ShellHistoryParser(BaseParser):
    """Parses bash_history and zsh_history (including extended ': <epoch>:0;<cmd>' format)."""

    @property
    def parser_name(self) -> str:
        return "UNIX_SHELL_HISTORY_PARSER"

    def parse_lines(self, text: str, shell_type: str = "bash_history", user: Optional[str] = None) -> List[UnixLogEntry]:
        entries: List[UnixLogEntry] = []
        pending_ts = ""

        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue

            # bash_history timestamp comment (#1700000000)
            if stripped.startswith("#") and stripped[1:].isdigit():
                epoch = int(stripped[1:])
                pending_ts = datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                continue

            # zsh_history extended format (: 1700000000:0;command)
            m_zsh = _ZSH_EXT_RE.match(stripped)
            if m_zsh:
                epoch = int(m_zsh.group(1))
                ts = datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                cmd = m_zsh.group(2).strip()
            else:
                ts = pending_ts
                pending_ts = ""
                cmd = stripped

            score = 40.0 if any(kw in cmd.lower() for kw in _SUSPICIOUS_CMD_KEYWORDS) else 0.0
            entries.append(
                UnixLogEntry(
                    source=shell_type,
                    timestamp_utc=ts,
                    host=user,
                    process=shell_type,
                    message=cmd,
                    suspicion_score=score,
                    metadata={"user": user} if user else {},
                )
            )
        return entries

    def to_normalized_events(self, entries: List[UnixLogEntry]) -> List[NormalizedEvent]:
        return [
            NormalizedEvent(
                timestamp_utc=e.timestamp_utc,
                source_artifact=e.source,
                event_type="SHELL_COMMAND_EXECUTED",
                description=f"Command: {e.message}",
                file_path=e.host,
                suspicion_score=e.suspicion_score,
                metadata=e.metadata,
            )
            for e in entries
        ]


class MacOSUnifiedLogParser(BaseParser):
    """Parses macOS Unified Logs exported via `log show --style json`."""

    @property
    def parser_name(self) -> str:
        return "MACOS_UNIFIED_LOG_PARSER"

    def parse_json(self, json_text: str) -> List[UnixLogEntry]:
        stripped = json_text.strip()
        if not stripped:
            return []

        records = json.loads(stripped) if stripped.startswith("[") else [
            json.loads(line) for line in stripped.splitlines() if line.strip()
        ]

        entries: List[UnixLogEntry] = []
        for rec in records:
            ts = str(rec.get("timestamp") or "")
            proc = str(rec.get("processImagePath") or rec.get("senderImagePath") or "macos")
            msg = str(rec.get("eventMessage") or "")
            subsystem = str(rec.get("subsystem") or "")
            msg_type = str(rec.get("messageType") or "Default")
            score = 30.0 if msg_type.lower() in ("error", "fault") else 0.0

            entries.append(
                UnixLogEntry(
                    source="macos_unified",
                    timestamp_utc=ts,
                    host=rec.get("machTimestamp"),
                    process=proc,
                    message=msg,
                    suspicion_score=score,
                    metadata={"subsystem": subsystem, "message_type": msg_type},
                )
            )
        return entries

    def to_normalized_events(self, entries: List[UnixLogEntry]) -> List[NormalizedEvent]:
        return [
            NormalizedEvent(
                timestamp_utc=e.timestamp_utc,
                source_artifact="macOS_UnifiedLog",
                event_type="MACOS_LOG_EVENT",
                description=f"[{e.process}] {e.message}",
                file_path=e.process,
                suspicion_score=e.suspicion_score,
                metadata=e.metadata,
            )
            for e in entries
        ]
