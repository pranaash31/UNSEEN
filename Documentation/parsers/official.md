# Subsystem 3: Automated Artifact Extraction (`app/parsers/`)

## 1. Objective
To automatically extract and normalize key forensic artifacts from NTFS filesystems and Windows execution records into a single chronological event stream (`NormalizedEvent`).

## 2. Filesystem & Anti-Forensics (`mft_parser.py`, `usnjrnl_parser.py`)
- **`$MFT` Parser (`MFTParser`):**
  - Extracts full directory paths, file sizes, and allocated vs. deleted file entries from 1024-byte NTFS `$MFT` records.
  - Compares `$STANDARD_INFORMATION` (`0x10`) vs. `$FILE_NAME` (`0x30`) MACB timestamps to automatically detect **timestomping** (anti-forensic clock manipulation).
- **`$UsnJrnl` Parser (`UsnJrnlParser`):**
  - Parses `USN_RECORD_V2` entries from `$UsnJrnl:$J` to track file creation, deletion, renaming, and data modification events.

## 3. Windows Execution Artifacts (`prefetch_parser.py`, `execution_artifacts.py`)
- **Prefetch (`.pf`) Parser (`PrefetchParser`):**
  - Parses Windows Prefetch files (v17, v23, v26, v30) to extract executable name, run count, last run times, and loaded DLL/file lists.
- **Shimcache (`ShimcacheParser`):**
  - Parses Windows 10/11 `AppCompatCache` (`10ts`) binary blobs to prove program execution even after binaries are deleted.
- **Amcache (`AmcacheParser`):**
  - Normalizes `Amcache.hve` program records (`SHA-1`, file size, publisher, link date) into timeline events.

## 4. User Activity Artifacts (`user_activity_parsers.py`)
- **LNK (`.lnk` Shell Link) Parser (`LNKParser`):**
  - Parses Windows `.lnk` binary headers (`0x4C`) to extract target paths, file sizes, MACB timestamps, and flags removable USB drives or network shares.
- **Shellbags Parser (`ShellbagParser`):**
  - Reconstructs user folder browsing history from `BagMRU` records, including accessed USB drives and network shares.
- **Jump Lists Parser (`JumpListParser`):**
  - Normalizes `.automaticDestinations-ms` and `.customDestinations-ms` records to track recently opened files and access counts.

## 5. Recycle Bin & Volume Shadow Copies (`recycle_vss_parsers.py`)
- **Recycle Bin (`RecycleBinParser`):**
  - Parses `$I` metadata files (v1 Vista/Win7 and v2 Win10/11) inside `$Recycle.Bin` to recover original deleted file paths, file sizes, and deletion timestamps.
- **Volume Shadow Copies (`VSSParser`):**
  - Enumerates available Volume Shadow Copy (VSS) snapshots and their volume offsets for historical file recovery.

## 6. High-Speed Event Log & Sigma Rule Processing (`evtx_sidecar.py`)
- **Hayabusa Integration:**
  - Executes the compiled Rust `hayabusa` engine to scan `.evtx` Windows Event Logs against Sigma rules and maps severity levels (`critical`, `high`, `medium`, `low`) to suspicion scores.
- **Chainsaw & Non-Blocking `QProcess` Worker (`EvtxSidecarRunner`):**
  - Integrates `chainsaw` for fast Sigma rule hunting and runs both Rust sidecars via non-blocking `PySide6.QtCore.QProcess` (with `subprocess` fallback for headless CLI).

## 7. Critical Security & Sysmon Event Focus (`critical_events.py`)
- **Authentication & Privilege Escalation (`CriticalEventFilter`):**
  - Prioritizes `4624` (Logon), `4625` (Failed Logon), `4648` (Explicit Credentials), and `4672` (Special Privileges Assigned) with MITRE ATT&CK mapping.
- **Persistence, Execution, Network & PowerShell:**
  - Prioritizes `7045` (Service Installed), `4698` (Scheduled Task), `4688` / `Sysmon ID 1` (Process Creation), `Sysmon ID 3` (Network Connection), and `4104` (PowerShell Script Block Logging).

## 8. Linux & macOS Log Support (`unix_log_parsers.py`)
- **Syslog, Auth & Shell History (`SyslogAuthParser`, `ShellHistoryParser`):**
  - Parses `auth.log`, `syslog`, `bash_history`, and `zsh_history` (including extended timestamps), flagging SSH brute-force attempts, `sudo` escalations, and suspicious shell commands.
- **macOS Unified Logs (`MacOSUnifiedLogParser`):**
  - Parses `log show --style json` exports into normalized timeline events, highlighting `Error` and `Fault` entries.

## 9. Windows Registry Hive Forensics (`registry_persistence.py`)
- **Persistence Mechanisms (`RegistryPersistenceParser`):**
  - Audits `Run`, `RunOnce`, `Winlogon`, `Image File Execution Options (IFEO)`, and `AppInit_DLLs` across `SOFTWARE` and `NTUSER.DAT`.
- **Services & Suspicious Path Scoring:**
  - Audits `Services` keys in `SYSTEM` and boosts suspicion scores when values reference `\Temp\`, `\AppData\`, `powershell`, `cmd.exe`, or `rundll32`.
- **External Storage & USB Attribution (`usb_attribution.py`):**
  - Parses `SYSTEM\CurrentControlSet\Enum\USBSTOR` to extract vendor IDs, product names, serial numbers, and first/last connection times.
  - Correlates `SYSTEM\MountedDevices` to map removable drive serial numbers to assigned drive letters (e.g., `F:`).
- **User Activity & Account Profiling (`account_profiling.py`):**
  - Extracts `SAM` local user RIDs, login counts, and password last-set timestamps, plus `UserAssist` ROT13-decoded execution counters.
  - Parses `TypedPaths` (Explorer address bar history) and `RecentDocs` from `NTUSER.DAT`.

## 10. Network Activity, Browser & Communication (`network_srum.py`)
- **System Resource Usage Monitor (`SrumParser`):**
  - Parses `SRUDB.dat` ESE Network Data Usage tables (`{973F5D5C-1D90-4944-BE8E-24B94231A174}`) to quantify exact bytes sent and received per executable and user SID.
  - Aggregates per-executable totals and flags outbound data exfiltration spikes (`EXFILTRATION_SPIKE`).
- **Browser & Dark-Web Forensics (`browser_forensics.py`):**
  - Parses Chrome, Edge, and Brave Chromium SQLite databases (`History`, `urls`, `downloads`) in strict read-only mode.
  - Parses Firefox & Tor Browser `places.sqlite` (`moz_places`) and flags `.onion` / `.i2p` dark-web visits (`DARK_WEB_VISIT`).
- **Network Configuration & DNS Cache (`network_config.py`):**
  - Recovers Wi-Fi SSID profiles (`WLAN-AutoConfig`) and detects suspicious DNS hijacking/redirects in `hosts` files.
  - Parses `ARP` tables and `DHCP` leases into normalized timeline events.
