# Portable Per-Case Vault (`case_vault.py`)

## 1. Objective
To store everything about a single NIA investigation inside one self-contained, portable folder (`cases/<NIA_CASE_ID>/`) so the entire case can be safely copied onto a USB drive or transferred between air-gapped forensic workstations without breaking any links or databases.

## 2. Folder Structure
```text
cases/<NIA_CASE_ID>/
├── timeline.duckdb      # Fast analytical database for super-timeline events
├── case_meta.sqlite     # Case details, ingested exhibits, and partition tables
├── custody_chain.json   # Tamper-evident SHA-256 Merkle chain + Ed25519 signatures
└── exports/             # Court-ready BSA 63(4) certificates, PDFs, JSON, and proofs
```

## 3. Key Features
- **Safe Case IDs (`sanitize_case_id`):** Automatically converts slashes or special characters (e.g. `NIA/RC-01/2026` -> `NIA_RC-01_2026`) and blocks path-traversal attempts (`..`).
- **Exhibit Registration (`register_exhibit`):** Saves exhibit hashes, partition layouts, and tamper status into `case_meta.sqlite`, and automatically records `EVIDENCE_INTAKE` into `custody_chain.json`.
- **Vault Integrity Check (`verify_vault`):** Verifies that all 4 required components exist and that the cryptographic custody chain is unbroken after moving the folder to a new workstation.
- **Live Chain Integrity Auditor (`strict_audit` / `export_audit_trail`):** Automatically runs `verify_chain()` every time a case is opened or exported, recalculating all block hashes and raising `ChainTamperedError` with the exact `broken_block_index` if external tampering occurred.
