"""
Streaming Hasher & Verification Engine (Evidence Intake Worker)
Department 1: Cyber Triage & Evidence Ingestion (SIH1744 / NIA Specification)
"""

from __future__ import annotations

import hashlib
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from .image_reader import ForensicImageReader, PartitionInfo

# Default chunk size: 8 megabytes for high-throughput streaming
DEFAULT_CHUNK_SIZE = 8 * 1024 * 1024


# ---------------------------------------------------------------------------
# Data Models & Exceptions
# ---------------------------------------------------------------------------
class OperationCancelledError(Exception):
    """Raised when evidence verification or hashing is cancelled by the investigator."""
    pass


class EvidenceTamperedError(Exception):
    """Raised when a bit-flip or hash mismatch is detected, halting automated triage."""
    def __init__(self, result: IntakeVerificationResult):
        self.result = result
        self.mismatch_details = result.mismatch_details
        super().__init__(
            f"TAMPER ALERT: Exhibit '{result.image_path.name}' is COMPROMISED. "
            + "; ".join(result.mismatch_details)
        )


@dataclass(frozen=True)
class HashProgress:
    """Snapshot of active evidence streaming and hashing throughput."""
    bytes_processed: int
    total_bytes: int
    progress_percent: float
    throughput_mb_s: float
    elapsed_sec: float
    estimated_remaining_sec: Optional[float] = None


@dataclass
class IntakeVerificationResult:
    """Forensic verification report comparing computed hashes against acquisition records."""
    image_path: Path
    format_type: str
    total_bytes: int
    hashes: Dict[str, str]                       # {"md5": ..., "sha1": ..., "sha256": ...}
    embedded_hashes: Dict[str, str]              # Acquisition hashes extracted from container headers
    is_verified: bool                            # True if no mismatch detected against embedded records
    mismatch_details: List[str]                  # Detailed breakdown of any hash discrepancies
    partitions: List[PartitionInfo]              # Discovered partition table entries
    duration_sec: float                          # Total execution time in seconds
    throughput_mb_s: float                       # Average hashing throughput across the stream
    cancelled: bool = False                      # True if worker was cancelled before completion
    error: Optional[str] = None                  # Error message if an unhandled failure occurred
    hash_resolution_tier: str = "TIER_4_GENESIS_BASELINE"  # Active tier in 4-tier waterfall
    sidecar_sources: List[str] = field(default_factory=list)  # Sidecar files parsed in Tier 3
    exhibit_status: str = "VERIFIED"             # "VERIFIED" | "COMPROMISED" | "CANCELLED"
    triage_halted: bool = False                  # True if automated triage was halted due to tamper


# ---------------------------------------------------------------------------
# Tier 3: Companion Sidecar Hash Log Parser
# ---------------------------------------------------------------------------
_SIDECAR_EXTENSIONS = (".sha256", ".sha1", ".md5", ".txt", ".info")

_HEX_PATTERNS = {
    "sha256": re.compile(r"\b([a-fA-F0-9]{64})\b"),
    "sha1": re.compile(r"\b([a-fA-F0-9]{40})\b"),
    "md5": re.compile(r"\b([a-fA-F0-9]{32})\b"),
}

_LABELED_PATTERNS = {
    "sha256": re.compile(r"(?:sha[-_]?256(?:\s+(?:checksum|hash|digest))?)\s*[:=]\s*([a-fA-F0-9]{64})\b", re.IGNORECASE),
    "sha1": re.compile(r"(?:sha[-_]?1(?:\s+(?:checksum|hash|digest))?)\s*[:=]\s*([a-fA-F0-9]{40})\b", re.IGNORECASE),
    "md5": re.compile(r"(?:md5(?:\s+(?:checksum|hash|digest))?)\s*[:=]\s*([a-fA-F0-9]{32})\b", re.IGNORECASE),
}


def discover_sidecar_hashes(image_path: Union[str, Path]) -> Tuple[Dict[str, str], List[str]]:
    """
    Scans for companion sidecar hash logs (.sha256, .sha1, .md5, .txt, .info)
    adjacent to the forensic image and extracts valid cryptographic digests.
    Supports GNU coreutils (sha256sum/md5sum), FTK Imager, EnCase, and ewfacquire logs.
    """
    img_path = Path(image_path).resolve()
    parent = img_path.parent
    if not parent.exists():
        return {}, []

    candidates: List[Path] = []
    for ext in _SIDECAR_EXTENSIONS:
        # e.g., evidence.E01.sha256, evidence.E01.txt
        candidates.append(parent / f"{img_path.name}{ext}")
        # e.g., evidence.sha256, evidence.txt
        stem_candidate = parent / f"{img_path.stem}{ext}"
        if stem_candidate not in candidates:
            candidates.append(stem_candidate)

    discovered: Dict[str, str] = {}
    sources_used: List[str] = []

    for sidecar in candidates:
        if not sidecar.is_file():
            continue
        try:
            content = sidecar.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        file_matched = False
        ext_lower = sidecar.suffix.lower()

        # 1. Dedicated single-algorithm files (.sha256, .sha1, .md5)
        if ext_lower in (".sha256", ".sha1", ".md5"):
            algo = ext_lower.lstrip(".")
            if algo not in discovered:
                match = _HEX_PATTERNS[algo].search(content)
                if match:
                    discovered[algo] = match.group(1).lower()
                    file_matched = True

        # 2. Structured forensic logs (.txt, .info) — check labeled patterns first
        for algo, pattern in _LABELED_PATTERNS.items():
            if algo not in discovered:
                match = pattern.search(content)
                if match:
                    discovered[algo] = match.group(1).lower()
                    file_matched = True

        # 3. Fallback for .txt/.info containing bare coreutils-style lines
        if not file_matched and ext_lower in (".txt", ".info"):
            for line in content.splitlines():
                stripped = line.strip()
                if not stripped:
                    continue
                for algo, pattern in _HEX_PATTERNS.items():
                    if algo not in discovered:
                        m = pattern.match(stripped)
                        if m:
                            discovered[algo] = m.group(1).lower()
                            file_matched = True

        if file_matched:
            sources_used.append(sidecar.name)

    return discovered, sources_used


# ---------------------------------------------------------------------------
# Decoupled Streaming Hasher Service
# ---------------------------------------------------------------------------
class EvidenceHasher:
    """
    Decoupled streaming hashing and integrity verification service for forensic evidence.
    Streams uncompressed evidence blocks in 8MB chunks via ForensicImageReader
    to compute SHA-256, SHA-1, and MD5 in a single unified pass.
    """
    def __init__(self,
                 chunk_size: int = DEFAULT_CHUNK_SIZE,
                 cancel_event: Optional[threading.Event] = None):
        self.chunk_size = max(512, chunk_size)
        self._cancel_event = cancel_event or threading.Event()

    @property
    def cancel_event(self) -> threading.Event:
        return self._cancel_event

    def cancel(self) -> None:
        """Signals thread-safe cancellation."""
        self._cancel_event.set()

    def is_cancelled(self) -> bool:
        """Returns True if cancellation has been requested."""
        return self._cancel_event.is_set()

    def verify_image(self,
                     image_path: Union[str, Path],
                     progress_callback: Optional[Callable[[HashProgress], None]] = None,
                     expected_hashes: Optional[Dict[str, str]] = None,
                     enumerate_partitions: bool = True,
                     halt_on_tamper: bool = False) -> IntakeVerificationResult:
        """
        Streams through the evidence container, calculates MD5, SHA-1, and SHA-256 digests
        in a single pass, validates against embedded or expected hashes, and returns
        a structured forensic verification record.
        """
        image_path = Path(image_path).resolve()
        start_time = time.perf_counter()

        with ForensicImageReader(image_path) as reader:
            metadata = reader.get_metadata()
            total_bytes = metadata.size_bytes
            format_type = metadata.format_type

            # Initialise cryptographic hash contexts
            md5_ctx = hashlib.md5()
            sha1_ctx = hashlib.sha1()
            sha256_ctx = hashlib.sha256()

            bytes_processed = 0
            offset = 0

            # Single-pass streaming read loop
            while offset < total_bytes:
                if self.is_cancelled():
                    duration = max(time.perf_counter() - start_time, 0.0001)
                    return IntakeVerificationResult(
                        image_path=image_path,
                        format_type=format_type,
                        total_bytes=total_bytes,
                        hashes={},
                        embedded_hashes={},
                        is_verified=False,
                        mismatch_details=["Evidence hashing was cancelled by investigator."],
                        partitions=[],
                        duration_sec=duration,
                        throughput_mb_s=(bytes_processed / (1024 * 1024)) / duration,
                        cancelled=True,
                        error="Operation cancelled by user",
                    )

                read_size = min(self.chunk_size, total_bytes - offset)
                chunk = reader.read(offset, read_size)
                if not chunk:
                    break

                md5_ctx.update(chunk)
                sha1_ctx.update(chunk)
                sha256_ctx.update(chunk)

                bytes_processed += len(chunk)
                offset += len(chunk)

                if progress_callback:
                    elapsed = max(time.perf_counter() - start_time, 0.0001)
                    mb_proc = bytes_processed / (1024 * 1024)
                    throughput = mb_proc / elapsed
                    pct = (bytes_processed / total_bytes * 100.0) if total_bytes > 0 else 100.0
                    rem_bytes = max(0, total_bytes - bytes_processed)
                    eta = (rem_bytes / (1024 * 1024)) / throughput if throughput > 0 else 0.0

                    progress_callback(HashProgress(
                        bytes_processed=bytes_processed,
                        total_bytes=total_bytes,
                        progress_percent=pct,
                        throughput_mb_s=throughput,
                        elapsed_sec=elapsed,
                        estimated_remaining_sec=eta,
                    ))

            # Finalize computed cryptographic digests
            computed_hashes = {
                "md5": md5_ctx.hexdigest().lower(),
                "sha1": sha1_ctx.hexdigest().lower(),
                "sha256": sha256_ctx.hexdigest().lower(),
            }

            # Extract embedded container acquisition hashes
            embedded_hashes: Dict[str, str] = {}
            if metadata.stored_md5:
                embedded_hashes["md5"] = metadata.stored_md5.lower().strip()
            if metadata.stored_sha1:
                embedded_hashes["sha1"] = metadata.stored_sha1.lower().strip()
            if metadata.stored_sha256:
                embedded_hashes["sha256"] = metadata.stored_sha256.lower().strip()

            # ---------------------------------------------------------------
            # 4-Tier Acquisition Hash Resolution Waterfall
            # Tier 1: Manual hash from Investigating Officer (seizure memo)
            # Tier 2: Embedded hash in .E01/.Ex01 container footer/header
            # Tier 3: Companion sidecar hash logs (.sha256, .md5, .txt, .info)
            # Tier 4: UNSEEN computed SHA-256 as Genesis Baseline Hash
            # ---------------------------------------------------------------
            manual_hashes: Dict[str, str] = {}
            if expected_hashes:
                for k, v in expected_hashes.items():
                    if v:
                        manual_hashes[k.lower().strip()] = v.lower().strip()

            sidecar_hashes, sidecar_sources = discover_sidecar_hashes(image_path)

            if manual_hashes:
                target_hashes = manual_hashes
                resolution_tier = "TIER_1_MANUAL_MEMO"
            elif embedded_hashes:
                target_hashes = embedded_hashes
                resolution_tier = "TIER_2_EMBEDDED_CONTAINER"
            elif sidecar_hashes:
                target_hashes = sidecar_hashes
                resolution_tier = "TIER_3_SIDECAR_LOG"
            else:
                target_hashes = {}
                resolution_tier = "TIER_4_GENESIS_BASELINE"

            # Compare computed digests against target records
            mismatch_details: List[str] = []
            is_verified = True

            if target_hashes:
                for algo, target_val in target_hashes.items():
                    if algo in computed_hashes:
                        actual_val = computed_hashes[algo]
                        if actual_val != target_val:
                            is_verified = False
                            mismatch_details.append(
                                f"{algo.upper()} mismatch: expected '{target_val}', computed '{actual_val}'"
                            )

            # Instant Bit-Flip & Tamper Alerting:
            # If any single-bit discrepancy is detected, flag exhibit as COMPROMISED
            # and halt downstream automated triage (skip partition enumeration).
            exhibit_status = "VERIFIED" if is_verified else "COMPROMISED"
            triage_halted = not is_verified

            partitions: List[PartitionInfo] = []
            if enumerate_partitions and not triage_halted:
                try:
                    partitions = reader.enumerate_partitions()
                except Exception as exc:
                    mismatch_details.append(f"Partition discovery notice: {exc}")

            duration = max(time.perf_counter() - start_time, 0.0001)
            avg_throughput = (bytes_processed / (1024 * 1024)) / duration

            # Final 100% progress notification if callback registered
            if progress_callback:
                progress_callback(HashProgress(
                    bytes_processed=bytes_processed,
                    total_bytes=total_bytes,
                    progress_percent=100.0,
                    throughput_mb_s=avg_throughput,
                    elapsed_sec=duration,
                    estimated_remaining_sec=0.0,
                ))

            result = IntakeVerificationResult(
                image_path=image_path,
                format_type=format_type,
                total_bytes=total_bytes,
                hashes=computed_hashes,
                embedded_hashes=embedded_hashes,
                is_verified=is_verified,
                mismatch_details=mismatch_details,
                partitions=partitions,
                duration_sec=duration,
                throughput_mb_s=avg_throughput,
                cancelled=False,
                error=None,
                hash_resolution_tier=resolution_tier,
                sidecar_sources=sidecar_sources,
                exhibit_status=exhibit_status,
                triage_halted=triage_halted,
            )

            if triage_halted and halt_on_tamper:
                raise EvidenceTamperedError(result)

            return result


# ---------------------------------------------------------------------------
# Fallback Emitter & Worker (Zero-dependency headless CLI mode)
# ---------------------------------------------------------------------------
class FallbackWorkerSignals:
    """Headless signal-compatible emitter for environments where PySide6 is unavailable."""
    def __init__(self):
        self._slots: Dict[str, List[Callable]] = {
            "progress": [],
            "finished": [],
            "error": [],
            "cancelled": [],
            "tamper_detected": [],
        }

    class _SignalEmitter:
        def __init__(self, callbacks: List[Callable]):
            self._callbacks = callbacks

        def connect(self, slot: Callable) -> None:
            self._callbacks.append(slot)

        def emit(self, *args, **kwargs) -> None:
            for cb in list(self._callbacks):
                try:
                    cb(*args, **kwargs)
                except Exception:
                    pass

    @property
    def progress(self) -> FallbackWorkerSignals._SignalEmitter:
        return self._SignalEmitter(self._slots["progress"])

    @property
    def finished(self) -> FallbackWorkerSignals._SignalEmitter:
        return self._SignalEmitter(self._slots["finished"])

    @property
    def error(self) -> FallbackWorkerSignals._SignalEmitter:
        return self._SignalEmitter(self._slots["error"])

    @property
    def cancelled(self) -> FallbackWorkerSignals._SignalEmitter:
        return self._SignalEmitter(self._slots["cancelled"])

    @property
    def tamper_detected(self) -> FallbackWorkerSignals._SignalEmitter:
        return self._SignalEmitter(self._slots["tamper_detected"])


class FallbackIntakeWorker:
    """Headless fallback worker when PySide6 is not imported."""
    def __init__(self,
                 image_path: Union[str, Path],
                 chunk_size: int = DEFAULT_CHUNK_SIZE,
                 expected_hashes: Optional[Dict[str, str]] = None,
                 enumerate_partitions: bool = True):
        self.image_path = Path(image_path)
        self.chunk_size = chunk_size
        self.expected_hashes = expected_hashes
        self.enumerate_partitions = enumerate_partitions
        self.signals = FallbackWorkerSignals()
        self._hasher = EvidenceHasher(chunk_size=chunk_size)

    def cancel(self) -> None:
        self._hasher.cancel()

    def run(self) -> None:
        try:
            def on_progress(p: HashProgress) -> None:
                self.signals.progress.emit(
                    p.progress_percent,
                    p.throughput_mb_s,
                    p.bytes_processed,
                    p.total_bytes
                )

            result = self._hasher.verify_image(
                image_path=self.image_path,
                progress_callback=on_progress,
                expected_hashes=self.expected_hashes,
                enumerate_partitions=self.enumerate_partitions,
            )

            if result.cancelled:
                self.signals.cancelled.emit()
            else:
                self.signals.finished.emit(result)

        except OperationCancelledError:
            self.signals.cancelled.emit()
        except Exception as exc:
            self.signals.error.emit(str(exc))


# ---------------------------------------------------------------------------
# PySide6 QRunnable Worker
# ---------------------------------------------------------------------------
try:
    from PySide6.QtCore import QObject, QRunnable, Signal, Slot
    HAS_PYSIDE6 = True
except ImportError:
    HAS_PYSIDE6 = False


if HAS_PYSIDE6:
    class IntakeWorkerSignals(QObject):
        """Qt signal interface for evidence intake progress and completion."""
        # progress_pct, throughput_mb_s, bytes_processed, total_bytes
        progress = Signal(float, float, int, int)
        finished = Signal(object)      # IntakeVerificationResult
        error = Signal(str)            # Error message
        cancelled = Signal()           # Cancellation acknowledgment
        tamper_detected = Signal(object)  # Emitted immediately when exhibit is COMPROMISED

    class QtEvidenceIntakeWorker(QRunnable):
        """
        PySide6 QRunnable worker for background evidence verification.
        Emits progress and completion signals onto the Qt event loop.
        """
        def __init__(self,
                     image_path: Union[str, Path],
                     chunk_size: int = DEFAULT_CHUNK_SIZE,
                     expected_hashes: Optional[Dict[str, str]] = None,
                     enumerate_partitions: bool = True):
            super().__init__()
            self.image_path = Path(image_path)
            self.chunk_size = chunk_size
            self.expected_hashes = expected_hashes
            self.enumerate_partitions = enumerate_partitions
            self.signals = IntakeWorkerSignals()
            self._hasher = EvidenceHasher(chunk_size=chunk_size)

        def cancel(self) -> None:
            """Signals cancellation of the underlying streaming hasher."""
            self._hasher.cancel()

        @Slot()
        def run(self) -> None:
            """Entrypoint executed inside a QThreadPool thread."""
            try:
                def on_progress(p: HashProgress) -> None:
                    self.signals.progress.emit(
                        p.progress_percent,
                        p.throughput_mb_s,
                        p.bytes_processed,
                        p.total_bytes
                    )

                result = self._hasher.verify_image(
                    image_path=self.image_path,
                    progress_callback=on_progress,
                    expected_hashes=self.expected_hashes,
                    enumerate_partitions=self.enumerate_partitions,
                )

                if result.cancelled:
                    self.signals.cancelled.emit()
                elif result.triage_halted:
                    self.signals.tamper_detected.emit(result)
                    self.signals.finished.emit(result)
                else:
                    self.signals.finished.emit(result)

            except OperationCancelledError:
                self.signals.cancelled.emit()
            except Exception as exc:
                self.signals.error.emit(str(exc))

    EvidenceIntakeWorker = QtEvidenceIntakeWorker
else:
    EvidenceIntakeWorker = FallbackIntakeWorker
