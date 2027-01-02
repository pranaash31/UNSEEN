# Subsystem 7: NIA Investigator Command Center UI (`app/ui/`)

## 1. Sovereign Intelligence Design Language (`theme.py`)
- **Color Palette:** `#0D1117` obsidian slate canvas, `#161B22` elevated panels, `#30363D` 1px hairline borders, `#2563EB` official cobalt accent, `#059669` emerald integrity badge, and `4px` sharp geometry.

## 2. Persistent Classification & Custody Banner (`custody_banner.py`)
- **`ClassificationCustodyBanner`:** Displays `RESTRICTED // LAW ENFORCEMENT SENSITIVE`, active NIA Case/FIR ID, live `[SHA-256 INTEGRITY VERIFIED]` lock indicator, and synchronized `UTC + IST` digital clocks.


---

## 7.2 View 1 — Case Intake & Vault Screen (`app/ui/intake_view.py`)

### Case Registration Form & Drag-and-Drop Picker
- **`CaseIntakeView`** provides the formal case registration form with fields for:
  - **Case No.** (`case_no_input`)
  - **Officer Badge ID** (`officer_badge_input`)
  - **Examiner ID** (`examiner_id_input`)
  - **Exhibit Serial** (`exhibit_serial_input`)
- **`ImageDropZone`** accepts drag-and-drop or file-dialog selection for `.dd`, `.raw`, `.img`, `.E01`, and `.Ex01` forensic images and emits `image_selected(str)`.
- Clicking **Initialize Vault & Verify Image** emits `intake_requested(dict)` with `registration_data()`.

### Live Throughput, Partition Table & Merkle Genesis Status
- **Live Hashing Throughput**: `update_progress(pct, throughput_mb_s)` updates `hash_progress_bar` (`0-100%`) and `throughput_label` (`MB/s`).
- **Partition Layout Table**: `populate_partitions(partitions)` renders `PartitionInfo` rows across 6 columns (`Slot`, `Description`, `Filesystem`, `Start Sector`, `Size (Bytes)`, `Allocated`).
- **Merkle Genesis Block Status**: `set_genesis_status(sealed, block_hash)` toggles `genesis_status_label` between `MERKLE GENESIS: PENDING` and `MERKLE GENESIS: SEALED (<short_hash>)`.


---

## 7.3 View 2 — Executive Triage Overview (`app/ui/triage_overview.py`)

### KPI Strip & Top 15 AI-Ranked Leads Queue
- **KPI Strip**: `set_kpis(total_artifacts, critical_anomalies, ioc_hits, timestomped_files)` updates four executive metric cards.
- **Top 15 AI-Ranked Leads Queue**: `populate_leads(leads)` renders up to 15 prioritized leads (`TPS`, `Artifact / Process`, `MITRE Tactic`, `AI Rationale`).

### MITRE ATT&CK Tactic Heatmap & Chronological Attack Narrative
- **MITRE ATT&CK Tactic Heatmap**: `populate_mitre_heatmap(tactic_counts)` renders tactic cells color-coded by hit intensity (`0`, `1-4`, `5+`).
- **Chronological Attack Narrative**: `set_attack_narrative(narrative)` displays the auto-generated incident summary in a read-only panel.
