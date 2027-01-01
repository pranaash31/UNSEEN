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
