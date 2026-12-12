"""
Portable Per-Case Vault Structure (case_vault.py)
Department 1: Cyber Triage & Evidence Ingestion (SIH1744 / NIA Specification)

Creates an isolated, self-contained directory (cases/<NIA_CASE_ID>/) housing:
- timeline.duckdb    : Analytical super-timeline database (DuckDB)
- case_meta.sqlite   : Structured case, exhibit, and partition metadata (SQLite)
- custody_chain.json : Tamper-evident SHA-256 Merkle chain (CustodyLedger)
- exports/           : Court-admissible reports, BSA 63(4) certificates, and proofs

Designed for secure transfer across air-gapped forensic workstations.
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

try:
    import duckdb  # type: ignore
    HAS_DUCKDB = True
except ImportError:
    duckdb = None
    HAS_DUCKDB = False

from .custody_ledger import (
    ChainTamperedError,
    CustodyAction,
    CustodyLedger,
    LedgerVerificationResult,
    OfficerIdentity,
)


def sanitize_case_id(case_id: str) -> str:
    """
    Sanitizes an NIA Case ID into a safe, portable directory name.
    Prevents path traversal while preserving readability (e.g. 'NIA/RC-01/2026' -> 'NIA_RC-01_2026').
    """
    cleaned = case_id.strip()
    if not cleaned:
        raise ValueError("Case ID cannot be empty.")
    if ".." in cleaned:
        raise ValueError(f"Invalid Case ID (path traversal detected): {case_id}")
    sanitized = re.sub(r"[^A-Za-z0-9._-]+", "_", cleaned).strip("_")
    if not sanitized:
        raise ValueError(f"Case ID '{case_id}' contains no valid characters.")
    return sanitized


@dataclass(frozen=True)
class VaultIntegrityReport:
    """Status report for a portable per-case vault."""
    case_id: str
    vault_path: Path
    is_valid: bool
    has_timeline_db: bool
    has_meta_db: bool
    has_custody_chain: bool
    has_exports_dir: bool
    ledger_verification: Optional[LedgerVerificationResult] = None
    missing_components: tuple[str, ...] = ()


class CaseVault:
    """
    Isolated, self-contained per-case forensic vault at `<base_dir>/<NIA_CASE_ID>/`.
    """

    def __init__(
        self,
        case_id: str,
        base_dir: Union[str, Path] = "cases",
        officer: Optional[OfficerIdentity] = None,
        officer_badge_id: str = "NIA-CYBER-001",
        officer_name: str = "Investigating Officer",
        create_if_missing: bool = True,
        strict_audit: bool = False,
    ):
        self.raw_case_id = case_id
        self.case_id = sanitize_case_id(case_id)
        self.base_dir = Path(base_dir).resolve()
        self.vault_dir = self.base_dir / self.case_id

        self.timeline_db_path = self.vault_dir / "timeline.duckdb"
        self.meta_db_path = self.vault_dir / "case_meta.sqlite"
        self.custody_chain_path = self.vault_dir / "custody_chain.json"
        self.exports_dir = self.vault_dir / "exports"

        existed_before = self.custody_chain_path.exists()

        if create_if_missing:
            self._initialize_structure()
        elif not self.vault_dir.exists():
            raise FileNotFoundError(f"Case vault does not exist: {self.vault_dir}")

        self.ledger = CustodyLedger(
            ledger_file=self.custody_chain_path,
            default_officer=officer,
            default_officer_badge_id=officer_badge_id,
            default_officer_name=officer_name,
            auto_genesis=create_if_missing,
        )

        # Live Chain Integrity Auditor: verify_chain() every time a case is opened
        self.last_audit_result: LedgerVerificationResult = self.ledger.verify_chain()
        if existed_before and strict_audit and not self.last_audit_result.is_valid:
            raise ChainTamperedError(self.last_audit_result)

    def _initialize_structure(self) -> None:
        """Creates the vault directory, exports/, SQLite metadata DB, and DuckDB timeline DB."""
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.exports_dir.mkdir(parents=True, exist_ok=True)
        self._init_meta_sqlite()
        self._init_timeline_duckdb()

    def _init_meta_sqlite(self) -> None:
        """Initializes case_meta.sqlite with case_info, exhibits, and partitions tables."""
        with sqlite3.connect(self.meta_db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS case_info (
                    case_id TEXT PRIMARY KEY,
                    raw_case_id TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    agency TEXT DEFAULT 'National Investigation Agency (NIA)'
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS exhibits (
                    exhibit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    image_path TEXT NOT NULL,
                    format_type TEXT NOT NULL,
                    total_bytes INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    sha1 TEXT,
                    md5 TEXT,
                    exhibit_status TEXT NOT NULL,
                    hash_resolution_tier TEXT NOT NULL,
                    ingested_at_utc TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS partitions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    exhibit_id INTEGER NOT NULL,
                    slot INTEGER NOT NULL,
                    description TEXT,
                    filesystem_type TEXT,
                    start_sector INTEGER NOT NULL,
                    byte_offset INTEGER NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    is_allocated INTEGER NOT NULL,
                    FOREIGN KEY (exhibit_id) REFERENCES exhibits(exhibit_id)
                )
                """
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO case_info (case_id, raw_case_id, created_at_utc)
                VALUES (?, ?, ?)
                """,
                (
                    self.case_id,
                    self.raw_case_id,
                    datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                ),
            )
            conn.commit()

    def _init_timeline_duckdb(self) -> None:
        """Initializes timeline.duckdb with the super-timeline events schema."""
        if HAS_DUCKDB:
            conn = duckdb.connect(str(self.timeline_db_path))
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS timeline_events (
                        event_id VARCHAR,
                        timestamp_utc VARCHAR,
                        source_artifact VARCHAR,
                        event_type VARCHAR,
                        description VARCHAR,
                        suspicion_score DOUBLE DEFAULT 0.0,
                        metadata_json VARCHAR
                    )
                    """
                )
            finally:
                conn.close()
        else:
            # Fallback: touch file if duckdb is not installed in a minimal environment
            if not self.timeline_db_path.exists():
                self.timeline_db_path.touch()

    def register_exhibit(self, verification_result: Any, officer: Optional[OfficerIdentity] = None) -> int:
        """
        Records a verified (or compromised) exhibit and its partitions into case_meta.sqlite
        and anchors the intake event into custody_chain.json.
        Returns the SQLite exhibit_id.
        """
        now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with sqlite3.connect(self.meta_db_path) as conn:
            cursor = conn.execute(
                """
                INSERT INTO exhibits (
                    image_path, format_type, total_bytes, sha256, sha1, md5,
                    exhibit_status, hash_resolution_tier, ingested_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(verification_result.image_path),
                    verification_result.format_type,
                    verification_result.total_bytes,
                    verification_result.hashes.get("sha256", ""),
                    verification_result.hashes.get("sha1", ""),
                    verification_result.hashes.get("md5", ""),
                    getattr(verification_result, "exhibit_status", "VERIFIED" if verification_result.is_verified else "COMPROMISED"),
                    getattr(verification_result, "hash_resolution_tier", "TIER_4_GENESIS_BASELINE"),
                    now_utc,
                ),
            )
            exhibit_id = int(cursor.lastrowid)

            for part in getattr(verification_result, "partitions", []):
                conn.execute(
                    """
                    INSERT INTO partitions (
                        exhibit_id, slot, description, filesystem_type,
                        start_sector, byte_offset, size_bytes, is_allocated
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        exhibit_id,
                        part.slot,
                        part.description,
                        part.filesystem_type,
                        part.start_sector,
                        part.byte_offset,
                        part.size_bytes,
                        1 if part.is_allocated else 0,
                    ),
                )
            conn.commit()

        self.ledger.record_evidence_intake(verification_result, officer=officer)
        return exhibit_id

    def verify_vault(self) -> VaultIntegrityReport:
        """Verifies all required vault files exist and the custody Merkle chain is intact."""
        has_timeline = self.timeline_db_path.is_file()
        has_meta = self.meta_db_path.is_file()
        has_chain = self.custody_chain_path.is_file()
        has_exports = self.exports_dir.is_dir()

        missing: List[str] = []
        if not has_timeline:
            missing.append("timeline.duckdb")
        if not has_meta:
            missing.append("case_meta.sqlite")
        if not has_chain:
            missing.append("custody_chain.json")
        if not has_exports:
            missing.append("exports/")

        ledger_ver = self.ledger.verify_chain() if has_chain else None
        is_valid = bool(not missing and ledger_ver and ledger_ver.is_valid)

        return VaultIntegrityReport(
            case_id=self.case_id,
            vault_path=self.vault_dir,
            is_valid=is_valid,
            has_timeline_db=has_timeline,
            has_meta_db=has_meta,
            has_custody_chain=has_chain,
            has_exports_dir=has_exports,
            ledger_verification=ledger_ver,
            missing_components=tuple(missing),
        )

    def export_audit_trail(self, format: str = "text", strict_audit: bool = True) -> Path:
        """
        Live Chain Integrity Auditor on export: runs verify_chain() before exporting
        the custody audit trail into exports/. Raises ChainTamperedError if strict_audit=True.
        """
        audit = self.ledger.verify_chain()
        self.last_audit_result = audit
        if strict_audit and not audit.is_valid:
            raise ChainTamperedError(audit)

        ext = {"text": "txt", "markdown": "md", "json": "json"}.get(format.lower(), "txt")
        out_path = self.exports_dir / f"custody_audit.{ext}"
        out_path.write_text(self.ledger.export_court_audit_trail(format=format), encoding="utf-8")
        return out_path
