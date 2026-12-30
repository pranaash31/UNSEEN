# Subsystem 5: AI/ML Anomaly Detection, Scoring & Recommendation (`app/ml/`)

## 1. Objective
To eliminate investigator alert fatigue across hundreds of thousands of system events by computing an explainable Triage Priority Score (TPS, 0–100) and generating prioritized investigative leads.

## 2. Domain-Specific Forensic Feature Engineering (`feature_engineering.py`)
- **Shannon Entropy Calculation (`shannon_entropy`, `string_entropy`):**
  - Computes byte-level Shannon entropy (`0.0` to `8.0`) over executables and command-line arguments.
- **`ForensicFeatureExtractor`:**
  - Flags packed/encrypted binaries (`entropy >= 7.0` → `PACKED_OR_ENCRYPTED`) and Base64/XOR-obfuscated PowerShell command lines (`entropy >= 4.5` → `OBFUSCATED_CMD`).

## 3. Temporal Burst & Off-Hours Scoring (`temporal_scoring.py`)
- **Off-Hours IST Detection (`is_off_hours_ist`, `TemporalBurstScorer`):**
  - Converts UTC timestamps to Indian Standard Time (`UTC+05:30`) and flags anomalous late-night activity bursts (`01:00–05:00 IST`).
- **Rapid File-Deletion Cascades:**
  - Uses a sliding time window over `$MFT`, `$UsnJrnl`, and `$Recycle.Bin` deletion events to flag mass anti-forensic wiping (`DELETION_CASCADE`).

## 4. Execution Path & Masquerading Heuristics (`masquerading_heuristics.py`)
- **User-Writable Paths & Double Extensions (`MasqueradingDetector`):**
  - Flags binaries running from `\AppData\Local\Temp`, `\Users\Public`, or `\ProgramData`, as well as double extensions like `invoice.pdf.exe`.
- **System Process Typosquatting:**
  - Uses Levenshtein edit distance to catch typosquatted binaries (`svch0st.exe`) and flags critical Windows processes (`lsass.exe`, `svchost.exe`) executing outside `System32`/`SysWOW64`.

## 5. Process Ancestry Rarity (`process_ancestry.py`)
- **`ProcessAncestryScorer`:**
  - Scores abnormal parent-child execution pairs such as `winword.exe -> cmd.exe` or `explorer.exe -> rundll32.exe`.
  - Evaluates multi-hop execution chains (`winword.exe -> cmd.exe -> powershell.exe`) with an escalation bonus.

## 6. Hybrid Machine Learning: Unsupervised Outlier Detection (`anomaly_detector.py`)
- **`CaseAnomalyDetector` (`IsolationForest`):**
  - Dynamically trains an unsupervised `scikit-learn` `IsolationForest` per case on normalized event features (`cmdline_entropy`, `desc_len`, `is_off_hours_ist`, `suspicion_score`, `path_len`).
  - Isolates statistical outliers (`is_outlier=True`) and normalizes decision scores to `0.0–100.0` without external cloud updates or labeled training data.
- **Attack Path Reconstruction (`attack_graph.py`):**
  - Uses `NetworkX` (`nx.DiGraph`) to build a directed multi-layer graph linking `User Account -> Parent Process -> Child Process -> Registry Key / File / Remote IP`.
  - Computes node betweenness centrality (`isolate_patient_zero()`) to pinpoint the root-cause patient-zero execution chain.

## 7. Composite Triage Priority Score (`tps_scorer.py`)
- **TPS Formula (`TriagePriorityScorer`):**
  - `TPS = min(100, 0.35 * S_rule + 0.30 * S_ioc + 0.20 * S_ml_anomaly + 0.15 * S_context)`
  - Outputs an explainable breakdown, severity tier (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), and ranks findings by priority (`rank_findings()`).

## 8. Explainable AI Rationale Generator (`explainable_ai.py`)
- **`ExplainableAIGenerator`:**
  - Produces explicit human-readable reason tags (e.g., `[TPS 94: Sigma Critical + Shannon Entropy 7.72 + Rare Chain winword.exe -> powershell.exe + USER_WRITABLE_PATH]`).
  - Eliminates black-box ambiguity so NIA investigators can defend AI-prioritized findings in court.
