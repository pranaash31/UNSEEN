# Subsystem 3: Automated Artifact Extraction (`app/parsers/`)

## 1. Objective
To automatically extract and normalize key forensic artifacts from NTFS filesystems and Windows execution records into a single chronological event stream (`NormalizedEvent`).

## 2. Filesystem & Anti-Forensics (`mft_parser.py`, `usnjrnl_parser.py`)
- **`$MFT` Parser (`MFTParser`):**
  - Extracts full directory paths, file sizes, and allocated vs. deleted file entries from 1024-byte NTFS `$MFT` records.
  - Compares `$STANDARD_INFORMATION` (`0x10`) vs. `$FILE_NAME` (`0x30`) MACB timestamps to automatically detect **timestomping** (anti-forensic clock manipulation).
- **`$UsnJrnl` Parser (`UsnJrnlParser`):**
  - Parses `USN_RECORD_V2` entries from `$UsnJrnl:$J` to track file creation, deletion, renaming, and data modification events.
