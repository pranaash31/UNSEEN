# Subsystem 5: AI/ML Anomaly Detection, Scoring & Recommendation (`app/ml/`)

## 1. Objective
To eliminate investigator alert fatigue across hundreds of thousands of system events by computing an explainable Triage Priority Score (TPS, 0–100) and generating prioritized investigative leads.

## 2. Domain-Specific Forensic Feature Engineering (`feature_engineering.py`)
- **Shannon Entropy Calculation (`shannon_entropy`, `string_entropy`):**
  - Computes byte-level Shannon entropy (`0.0` to `8.0`) over executables and command-line arguments.
- **`ForensicFeatureExtractor`:**
  - Flags packed/encrypted binaries (`entropy >= 7.0` → `PACKED_OR_ENCRYPTED`) and Base64/XOR-obfuscated PowerShell command lines (`entropy >= 4.5` → `OBFUSCATED_CMD`).
