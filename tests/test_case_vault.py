"""
Unit Tests for Portable Per-Case Vault Structure (case_vault.py)
Department 1: Cyber Triage & Evidence Ingestion (SIH1744 / NIA Specification)
"""

import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from app.core.case_vault import CaseVault, VaultIntegrityReport, sanitize_case_id
from app.core.custody_ledger import ChainTamperedError
from app.core.intake_worker import EvidenceHasher
from tests.test_image_reader import create_synthetic_mbr_image


class TestCaseVault:
    """Verifies isolated per-case vault creation, DB initialization, and portability."""

    def test_sanitize_case_id(self):
        assert sanitize_case_id("NIA/RC-01/2026") == "NIA_RC-01_2026"
        assert sanitize_case_id("  CASE-2026-007  ") == "CASE-2026-007"
        with pytest.raises(ValueError):
            sanitize_case_id("")
        with pytest.raises(ValueError, match="path traversal"):
            sanitize_case_id("../etc/passwd")

    def test_vault_structure_creation_and_verification(self, tmp_path):
        vault = CaseVault(case_id="NIA/RC-05/2026", base_dir=tmp_path)

        assert vault.vault_dir == (tmp_path / "NIA_RC-05_2026").resolve()
        assert vault.timeline_db_path.is_file()
        assert vault.meta_db_path.is_file()
        assert vault.custody_chain_path.is_file()
        assert vault.exports_dir.is_dir()

        report = vault.verify_vault()
        assert isinstance(report, VaultIntegrityReport)
        assert report.is_valid is True
        assert report.missing_components == ()
        assert report.ledger_verification is not None
        assert report.ledger_verification.is_valid is True

    def test_register_exhibit_and_partitions(self, tmp_path):
        cases_dir = tmp_path / "cases"
        vault = CaseVault(case_id="NIA-RC-09", base_dir=cases_dir)

        img_path = create_synthetic_mbr_image(tmp_path, sector_size=512, total_sectors=100)
        result = EvidenceHasher().verify_image(img_path)

        exhibit_id = vault.register_exhibit(result)
        assert exhibit_id == 1

        # Verify SQLite metadata
        with sqlite3.connect(vault.meta_db_path) as conn:
            exhibits = conn.execute("SELECT sha256, exhibit_status FROM exhibits").fetchall()
            assert len(exhibits) == 1
            assert exhibits[0][0] == result.hashes["sha256"]
            assert exhibits[0][1] == "VERIFIED"

            parts = conn.execute("SELECT COUNT(*) FROM partitions WHERE exhibit_id = ?", (exhibit_id,)).fetchone()
            assert parts[0] == len(result.partitions)

        # Verify custody chain recorded the intake
        assert vault.ledger.length == 2  # GENESIS + EVIDENCE_INTAKE
        assert vault.verify_vault().is_valid is True

    def test_air_gapped_portability_across_directories(self, tmp_path):
        src_base = tmp_path / "workstation_a" / "cases"
        dst_base = tmp_path / "workstation_b" / "cases"

        vault_a = CaseVault(case_id="NIA-PORTABLE-01", base_dir=src_base)
        img_path = create_synthetic_mbr_image(tmp_path, sector_size=512, total_sectors=60)
        vault_a.register_exhibit(EvidenceHasher().verify_image(img_path))

        # Copy entire case folder to another workstation
        shutil.copytree(vault_a.vault_dir, dst_base / "NIA-PORTABLE-01")

        vault_b = CaseVault(case_id="NIA-PORTABLE-01", base_dir=dst_base, create_if_missing=False)
        report_b = vault_b.verify_vault()
        assert report_b.is_valid is True
        assert vault_b.ledger.length == 2

    def test_live_chain_integrity_auditor_on_open_and_export(self, tmp_path):
        vault = CaseVault(case_id="NIA-AUDIT-01", base_dir=tmp_path)
        img_path = create_synthetic_mbr_image(tmp_path, sector_size=512, total_sectors=60)
        vault.register_exhibit(EvidenceHasher().verify_image(img_path))

        # Valid export succeeds
        out_path = vault.export_audit_trail(format="json")
        assert out_path.is_file()

        # Tamper with Block #1 in custody_chain.json on disk
        doc = json.loads(vault.custody_chain_path.read_text(encoding="utf-8"))
        doc["blocks"][1]["details"]["total_bytes"] = 999999999
        vault.custody_chain_path.write_text(json.dumps(doc), encoding="utf-8")

        # Opening with strict_audit=True raises ChainTamperedError identifying Block #1
        with pytest.raises(ChainTamperedError, match="Block #1"):
            CaseVault(case_id="NIA-AUDIT-01", base_dir=tmp_path, create_if_missing=False, strict_audit=True)

        # Opening with strict_audit=False records broken_block_index in last_audit_result
        reopened = CaseVault(case_id="NIA-AUDIT-01", base_dir=tmp_path, create_if_missing=False)
        assert reopened.last_audit_result.is_valid is False
        assert reopened.last_audit_result.broken_block_index == 1

        # Exporting with strict_audit=True also raises ChainTamperedError
        with pytest.raises(ChainTamperedError, match="Block #1"):
            reopened.export_audit_trail(format="text", strict_audit=True)
