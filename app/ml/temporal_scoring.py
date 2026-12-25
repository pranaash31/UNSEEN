"""
Temporal Burst & Off-Hours Scoring
Subsystem 5: AI/ML Anomaly Detection, Scoring & Recommendation Engine (SIH1744 / NIA)

Evaluates execution and file-system timestamps against the suspect machine's
baseline activity profile, flagging anomalous late-night activity bursts
(01:00–05:00 IST) and rapid file-deletion cascades.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from app.parsers.base import NormalizedEvent

IST_TIMEZONE = timezone(timedelta(hours=5, minutes=30))


def parse_utc_iso(ts_str: str) -> Optional[datetime]:
    """Parses an ISO-8601 UTC timestamp string into a timezone-aware datetime."""
    if not ts_str:
        return None
    try:
        clean = ts_str.strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(clean)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def is_off_hours_ist(timestamp_utc: str, start_hour: int = 1, end_hour: int = 5) -> bool:
    """Returns True if the UTC timestamp falls within anomalous late-night IST hours (01:00–05:00 IST)."""
    dt = parse_utc_iso(timestamp_utc)
    if dt is None:
        return False
    ist_dt = dt.astimezone(IST_TIMEZONE)
    return start_hour <= ist_dt.hour < end_hour


@dataclass(frozen=True)
class TemporalAlert:
    """Represents a detected off-hours burst or rapid file-deletion cascade."""
    alert_type: str                 # "OFF_HOURS_BURST" | "DELETION_CASCADE"
    start_utc: str
    end_utc: str
    event_count: int
    suspicion_score: float
    description: str


class TemporalBurstScorer:
    """Detects anomalous late-night IST bursts and rapid file-deletion cascades."""

    def __init__(
        self,
        deletion_window_seconds: int = 60,
        deletion_threshold: int = 5,
        off_hours_burst_threshold: int = 3,
    ):
        self.deletion_window_seconds = deletion_window_seconds
        self.deletion_threshold = deletion_threshold
        self.off_hours_burst_threshold = off_hours_burst_threshold

    def detect_off_hours_bursts(self, events: List[NormalizedEvent]) -> List[TemporalAlert]:
        off_hours = [
            (parse_utc_iso(e.timestamp_utc), e)
            for e in events
            if is_off_hours_ist(e.timestamp_utc)
        ]
        valid = [(dt, e) for dt, e in off_hours if dt is not None]
        if len(valid) < self.off_hours_burst_threshold:
            return []

        valid.sort(key=lambda x: x[0])
        return [
            TemporalAlert(
                alert_type="OFF_HOURS_BURST",
                start_utc=valid[0][1].timestamp_utc,
                end_utc=valid[-1][1].timestamp_utc,
                event_count=len(valid),
                suspicion_score=min(90.0, 50.0 + len(valid) * 5.0),
                description=f"Anomalous off-hours activity (01:00–05:00 IST): {len(valid)} events detected",
            )
        ]

    def detect_deletion_cascades(self, events: List[NormalizedEvent]) -> List[TemporalAlert]:
        deletes = [
            (parse_utc_iso(e.timestamp_utc), e)
            for e in events
            if "DELETE" in e.event_type.upper() or "RECYCLED" in e.event_type.upper()
        ]
        valid = [(dt, e) for dt, e in deletes if dt is not None]
        if len(valid) < self.deletion_threshold:
            return []

        valid.sort(key=lambda x: x[0])
        window = timedelta(seconds=self.deletion_window_seconds)
        left = 0
        max_count = 0
        best_span = (valid[0][1].timestamp_utc, valid[0][1].timestamp_utc)

        for right in range(len(valid)):
            while valid[right][0] - valid[left][0] > window:
                left += 1
            count = right - left + 1
            if count > max_count:
                max_count = count
                best_span = (valid[left][1].timestamp_utc, valid[right][1].timestamp_utc)

        if max_count >= self.deletion_threshold:
            return [
                TemporalAlert(
                    alert_type="DELETION_CASCADE",
                    start_utc=best_span[0],
                    end_utc=best_span[1],
                    event_count=max_count,
                    suspicion_score=min(95.0, 65.0 + max_count * 3.0),
                    description=f"Rapid file-deletion cascade: {max_count} deletions within {self.deletion_window_seconds}s",
                )
            ]
        return []

    def analyze(self, events: List[NormalizedEvent]) -> List[TemporalAlert]:
        return self.detect_off_hours_bursts(events) + self.detect_deletion_cascades(events)
