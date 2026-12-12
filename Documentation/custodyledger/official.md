# Append-Only SHA-256 Merkle Custody Ledger (`custody_ledger.py`)

## 1. Objective
To maintain a tamper-evident, append-only cryptographic audit trail (`custody_chain.json`) that records every operational milestone in an investigation, mathematically proving that zero files, logs, or artifacts were altered or planted after seizure.

## 2. Operational Milestones Tracked
Every key step is appended as an immutable block:
- `CASE_CREATED` — Case vault initialized
- `IMAGE_VERIFIED` — Forensic image hashed & verified
- `PARSER_EXECUTED` — Artifact/filesystem parser run
- `ARTIFACT_PINNED` — Suspicious IOC or file pinned by investigator
- `DOSSIER_EXPORTED` — Final court report exported

## 3. Block Structure
Each block (`CustodyEntry`) binds together:
- `index` (`block_index`), `timestamp_utc`, `timestamp_ist` (`UTC+05:30`)
- `officer_badge_id`, `officer_name`, `officer_public_key`, `signature` (Ed25519)
- `exhibit_id`, `action` (`action_type`)
- `payload_hash`, `previous_hash`, `block_hash`, `merkle_root`

## 4. Verification & Court Export
- `verify_chain()` recomputes every `payload_hash`, `block_hash`, Ed25519 signature, backward link, and cumulative Merkle root from Block 0 to tip.
- Supports **Lightweight Merkle Inclusion Proofs** (`generate_merkle_proof`) and **RFC 3161 Trusted Timestamping** (`anchor_merkle_root_tsa`).
