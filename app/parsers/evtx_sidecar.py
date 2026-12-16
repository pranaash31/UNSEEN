"""
High-Speed Windows Event Log (.evtx) & Sigma Rule Processing (Rust Sidecars)
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)

Integrates compiled Rust engines (Hayabusa & Chainsaw) via non-blocking QProcess
workers (with headless subprocess fallback) to scan millions of .evtx records
against embedded Sigma detection rules.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Union

from .base import BaseParser, NormalizedEvent

SEVERITY_SCORES: Dict[str, float] = {
    "critical": 95.0,
    "high": 80.0,
    "medium": 55.0,
    "low": 25.0,
    "informational": 5.0,
    "info": 5.0,
}


@dataclass(frozen=True)
class SigmaAlert:
    """Normalized Sigma rule detection emitted by Hayabusa or Chainsaw."""
    engine: str                     # "hayabusa" | "chainsaw"
    timestamp_utc: str
    rule_title: str
    severity: str                   # critical, high, medium, low, informational
    event_id: int
    channel: str
    computer: Optional[str] = None
    mitre_tactics: List[str] = field(default_factory=list)
    mitre_tags: List[str] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)

    @property
    def suspicion_score(self) -> float:
        return SEVERITY_SCORES.get(self.severity.lower(), 30.0)


def parse_hayabusa_json(json_text: str) -> List[SigmaAlert]:
    """Parses Hayabusa JSON/JSONL output into typed SigmaAlert objects."""
    alerts: List[SigmaAlert] = []
    stripped = json_text.strip()
    if not stripped:
        return alerts

    records: List[Dict[str, Any]] = []
    if stripped.startswith("["):
        records = json.loads(stripped)
    else:
        for line in stripped.splitlines():
            line = line.strip()
            if line:
                records.append(json.loads(line))

    for rec in records:
        alerts.append(
            SigmaAlert(
                engine="hayabusa",
                timestamp_utc=str(rec.get("Timestamp") or rec.get("timestamp") or ""),
                rule_title=str(rec.get("RuleTitle") or rec.get("rule_title") or "Unknown Rule"),
                severity=str(rec.get("Level") or rec.get("level") or "medium").lower(),
                event_id=int(rec.get("EventID") or rec.get("event_id") or 0),
                channel=str(rec.get("Channel") or rec.get("channel") or "Security"),
                computer=rec.get("Computer") or rec.get("computer"),
                mitre_tactics=list(rec.get("MitreTactics") or []),
                mitre_tags=list(rec.get("MitreTags") or []),
                details=rec.get("Details") if isinstance(rec.get("Details"), dict) else {"raw": rec},
            )
        )
    return alerts


def parse_chainsaw_json(json_text: str) -> List[SigmaAlert]:
    """Parses Chainsaw JSON output into typed SigmaAlert objects."""
    alerts: List[SigmaAlert] = []
    stripped = json_text.strip()
    if not stripped:
        return alerts

    records = json.loads(stripped)
    if not isinstance(records, list):
        return alerts

    for rec in records:
        doc = rec.get("document", {}).get("data", {}).get("Event", {})
        sys_data = doc.get("System", {})
        alerts.append(
            SigmaAlert(
                engine="chainsaw",
                timestamp_utc=str(rec.get("timestamp") or sys_data.get("TimeCreated_attributes", {}).get("SystemTime") or ""),
                rule_title=str(rec.get("name") or "Chainsaw Detection"),
                severity=str(rec.get("level") or "medium").lower(),
                event_id=int(sys_data.get("EventID") or 0),
                channel=str(sys_data.get("Channel") or "Security"),
                computer=sys_data.get("Computer"),
                mitre_tags=list(rec.get("tags") or []),
                details=rec,
            )
        )
    return alerts


try:
    from PySide6.QtCore import QObject, QProcess, Signal
    HAS_PYSIDE6_PROCESS = True
except ImportError:
    HAS_PYSIDE6_PROCESS = False


class EvtxSidecarRunner(BaseParser):
    """
    Executes compiled Rust engines (Hayabusa & Chainsaw) via non-blocking QProcess
    (when Qt is active) or subprocess (headless CLI/CI) to scan .evtx logs.
    """

    def __init__(
        self,
        hayabusa_bin: Optional[Union[str, Path]] = None,
        chainsaw_bin: Optional[Union[str, Path]] = None,
        sigma_rules_dir: Optional[Union[str, Path]] = None,
    ):
        self.hayabusa_bin = str(hayabusa_bin) if hayabusa_bin else shutil.which("hayabusa")
        self.chainsaw_bin = str(chainsaw_bin) if chainsaw_bin else shutil.which("chainsaw")
        self.sigma_rules_dir = str(sigma_rules_dir) if sigma_rules_dir else None

    @property
    def parser_name(self) -> str:
        return "EVTX_RUST_SIDECAR_PARSER"

    def build_hayabusa_args(self, evtx_dir: Union[str, Path], output_json: Union[str, Path]) -> List[str]:
        args = ["json-timeline", "-d", str(evtx_dir), "-o", str(output_json), "-L", "-q"]
        if self.sigma_rules_dir:
            args.extend(["-r", self.sigma_rules_dir])
        return args

    def build_chainsaw_args(self, evtx_dir: Union[str, Path], output_json: Union[str, Path]) -> List[str]:
        args = ["hunt", str(evtx_dir), "--json", "-o", str(output_json)]
        if self.sigma_rules_dir:
            args.extend(["-s", self.sigma_rules_dir])
        return args

    def run_sync(
        self,
        engine: str,
        evtx_dir: Union[str, Path],
        output_json: Union[str, Path],
        timeout_sec: float = 300.0,
    ) -> List[SigmaAlert]:
        """Runs Hayabusa or Chainsaw synchronously via subprocess and parses output."""
        eng = engine.lower().strip()
        if eng == "hayabusa":
            if not self.hayabusa_bin:
                raise FileNotFoundError("Hayabusa binary not found in PATH or configured path.")
            cmd = [self.hayabusa_bin] + self.build_hayabusa_args(evtx_dir, output_json)
        elif eng == "chainsaw":
            if not self.chainsaw_bin:
                raise FileNotFoundError("Chainsaw binary not found in PATH or configured path.")
            cmd = [self.chainsaw_bin] + self.build_chainsaw_args(evtx_dir, output_json)
        else:
            raise ValueError(f"Unsupported EVTX sidecar engine: {engine}")

        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec, check=True)
        _ = proc.stdout
        out_file = Path(output_json)
        if not out_file.is_file():
            return []
        raw_text = out_file.read_text(encoding="utf-8", errors="replace")
        return parse_hayabusa_json(raw_text) if eng == "hayabusa" else parse_chainsaw_json(raw_text)

    def start_async_qprocess(
        self,
        engine: str,
        evtx_dir: Union[str, Path],
        output_json: Union[str, Path],
        on_finished: Optional[Callable[[List[SigmaAlert]], None]] = None,
        on_error: Optional[Callable[[str], None]] = None,
    ) -> Any:
        """
        Launches Hayabusa or Chainsaw as a non-blocking PySide6 QProcess worker.
        Returns the QProcess instance.
        """
        if not HAS_PYSIDE6_PROCESS:
            raise RuntimeError("PySide6.QtCore.QProcess is unavailable in this environment.")

        eng = engine.lower().strip()
        binary = self.hayabusa_bin if eng == "hayabusa" else self.chainsaw_bin
        if not binary:
            raise FileNotFoundError(f"{eng} binary not found.")

        args = (
            self.build_hayabusa_args(evtx_dir, output_json)
            if eng == "hayabusa"
            else self.build_chainsaw_args(evtx_dir, output_json)
        )

        qproc = QProcess()

        def _handle_finished(exit_code: int, _exit_status: Any) -> None:
            if exit_code != 0:
                err = bytes(qproc.readAllStandardError()).decode("utf-8", errors="replace")
                if on_error:
                    on_error(f"{eng} exited with code {exit_code}: {err}")
                return
            out_file = Path(output_json)
            raw_text = out_file.read_text(encoding="utf-8", errors="replace") if out_file.is_file() else ""
            alerts = parse_hayabusa_json(raw_text) if eng == "hayabusa" else parse_chainsaw_json(raw_text)
            if on_finished:
                on_finished(alerts)

        qproc.finished.connect(_handle_finished)
        qproc.start(binary, args)
        return qproc

    def to_normalized_events(self, alerts: List[SigmaAlert]) -> List[NormalizedEvent]:
        events: List[NormalizedEvent] = []
        for alert in alerts:
            events.append(
                NormalizedEvent(
                    timestamp_utc=alert.timestamp_utc,
                    source_artifact=f"EVTX:{alert.engine}",
                    event_type="SIGMA_ALERT",
                    description=f"[{alert.severity.upper()}] {alert.rule_title} (EventID {alert.event_id} on {alert.channel})",
                    file_path=alert.computer,
                    suspicion_score=alert.suspicion_score,
                    metadata={
                        "engine": alert.engine,
                        "severity": alert.severity,
                        "event_id": alert.event_id,
                        "channel": alert.channel,
                        "mitre_tactics": alert.mitre_tactics,
                        "mitre_tags": alert.mitre_tags,
                    },
                )
            )
        return events
