# Subsystem 4: Offline Threat Intelligence & IOC Matching (`app/intel/`)

## 1. Objective
To operate 100% offline using locally bundled, version-controlled threat intelligence databases tailored for NIA counter-terrorism and national security investigations.

## 2. Compiled YARA-X Binary Scanner (`yara_scanner.py`)
- **`YaraXScanner`:** Compiles YARA-X rule bundles in-memory using `yara_x.Compiler` and scans carved executables, scripts, archives, and memory buffers without any internet access.
- **Covered Threat Categories:** Ransomware notes, Remote Access Trojans (RATs), Keyloggers, Web Shells, and custom NIA signatures (`DEFAULT_NIA_YARA_RULES` or custom `.yar` directories).

## 3. Multi-Type IOC Correlation Engine (`ioc_correlator.py`)
- **`IOCCorrelator`:** Cross-references extracted artifacts against an indexed local SQLite threat database (`ioc_indicators` with `idx_ioc_lookup`) for fast offline matching.
- **Supported IOCs & Feeds:** Matches `MD5`, `SHA-1`, `SHA-256`, `IPv4`, `IPv6`, `domain`, `URL`, `mutex`, and `email` indicators curated from ThreatFox, MalwareBazaar, AlienVault OTX, and NIA watchlists.

## 4. Heuristic & Regex Artifact Hunter (`regex_hunter.py`)
- **`RegexHunter`:** Scans unallocated clusters and documents for Bitcoin/Monero/USDT wallets, `.onion` URLs, Telegram/Signal invites, IMEI/IMSI numbers, and Indian identity/financial patterns (PAN, Aadhaar, UPI).

## 5. MITRE ATT&CK Auto-Tagging (`mitre_mapper.py`)
- **`MitreTagger`:** Automatically maps Sigma rule hits, YARA matches, and Registry persistence findings to official MITRE ATT&CK Tactics and Techniques (e.g., `TA0002 Execution / T1059.001 PowerShell`).
