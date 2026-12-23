# Subsystem 4: Offline Threat Intelligence & IOC Matching (`app/intel/`)

## 1. Objective
To operate 100% offline using locally bundled, version-controlled threat intelligence databases tailored for NIA counter-terrorism and national security investigations.

## 2. Compiled YARA-X Binary Scanner (`yara_scanner.py`)
- **`YaraXScanner`:** Compiles YARA-X rule bundles in-memory using `yara_x.Compiler` and scans carved executables, scripts, archives, and memory buffers without any internet access.
- **Covered Threat Categories:** Ransomware notes, Remote Access Trojans (RATs), Keyloggers, Web Shells, and custom NIA signatures (`DEFAULT_NIA_YARA_RULES` or custom `.yar` directories).
