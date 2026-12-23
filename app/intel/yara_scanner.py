"""
Compiled YARA-X Binary Scanner
Subsystem 4: Offline Threat Intelligence & IOC Matching Engine (SIH1744 / NIA)

Scans carved executables, scripts, archives, and memory strings against compiled
YARA-X rule bundles covering ransomware, RATs, keyloggers, web shells, and
custom NIA signatures—operating 100% offline.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

try:
    import yara_x  # type: ignore
    HAS_YARA_X = True
except ImportError:
    yara_x = None
    HAS_YARA_X = False

from app.parsers.base import NormalizedEvent

DEFAULT_NIA_YARA_RULES = r"""
rule NIA_Ransomware_Note_Indicator {
    meta:
        category = "Ransomware"
        severity = "critical"
    strings:
        $s1 = "YOUR FILES ARE ENCRYPTED" nocase
        $s2 = "DECRYPT_FILES" nocase
        $s3 = "bitcoin" nocase
    condition:
        2 of ($s1, $s2, $s3)
}

rule NIA_RAT_Reverse_Shell_Indicator {
    meta:
        category = "RAT"
        severity = "high"
    strings:
        $s1 = "powershell.exe -nop -w hidden -enc" nocase
        $s2 = "Invoke-Mimikatz" nocase
        $s3 = "WSAStartup" ascii
    condition:
        any of ($s1, $s2) or ($s3 and $s1)
}

rule NIA_Keylogger_API_Pattern {
    meta:
        category = "Keylogger"
        severity = "high"
    strings:
        $api1 = "SetWindowsHookExA" ascii
        $api2 = "GetAsyncKeyState" ascii
    condition:
        all of ($api1, $api2)
}

rule NIA_WebShell_PHP_Eval {
    meta:
        category = "WebShell"
        severity = "critical"
    strings:
        $php = "<?php" nocase
        $exec1 = "eval($_POST" nocase
        $exec2 = "system($_GET" nocase
    condition:
        $php and any of ($exec1, $exec2)
}
"""


@dataclass(frozen=True)
class YaraMatch:
    """Represents a single YARA-X rule match on a binary or memory buffer."""
    rule_name: str
    namespace: str
    category: str
    severity: str
    target_name: str
    matched_strings: List[str] = field(default_factory=list)
