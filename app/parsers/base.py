"""
Base Parser & Normalized Event Schema
Subsystem 3: Automated Artifact Extraction & Multi-Engine Parsing (SIH1744 / NIA)
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class NormalizedEvent:
    """Unified chronological event emitted by all UNSEEN forensic parsers."""
    timestamp_utc: str
    source_artifact: str          # e.g., "$MFT", "$UsnJrnl", "EVTX", "Registry"
    event_type: str               # e.g., "FILE_CREATED", "FILE_MODIFIED", "TIMESTOMP_DETECTED"
    description: str
    file_path: Optional[str] = None
    suspicion_score: float = 0.0
    metadata: Dict[str, Any] = field(default_factory=dict)


class BaseParser(ABC):
    """Abstract base class for all UNSEEN artifact parsers."""

    @property
    @abstractmethod
    def parser_name(self) -> str:
        """Human-readable parser identifier."""

    @abstractmethod
    def to_normalized_events(self, *args: Any, **kwargs: Any) -> List[NormalizedEvent]:
        """Normalizes parsed artifacts into chronological NormalizedEvent records."""
