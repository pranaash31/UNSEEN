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
