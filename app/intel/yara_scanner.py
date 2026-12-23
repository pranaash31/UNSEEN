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


_SEVERITY_SCORES: Dict[str, float] = {
    "critical": 95.0,
    "high": 80.0,
    "medium": 55.0,
    "low": 25.0,
}


class YaraXScanner:
    """
    Offline compiled YARA-X binary & memory scanner.
    """

    def __init__(self, rules_source: Optional[str] = None, rules_dir: Optional[Union[str, Path]] = None):
        if not HAS_YARA_X:
            raise RuntimeError("The 'yara-x' package is required for YaraXScanner.")

        compiler = yara_x.Compiler()
        if rules_source:
            compiler.add_source(rules_source)
        elif rules_dir:
            r_dir = Path(rules_dir)
            for yar_file in sorted(r_dir.glob("*.yar*")):
                compiler.add_source(yar_file.read_text(encoding="utf-8", errors="replace"))
        else:
            compiler.add_source(DEFAULT_NIA_YARA_RULES)

        self._rules = compiler.build()

    def scan_bytes(self, data: bytes, target_name: str = "<memory>") -> List[YaraMatch]:
        """Scans an in-memory byte buffer against compiled YARA-X rules."""
        scanner = yara_x.Scanner(self._rules)
        scan_results = scanner.scan(data)
        matches: List[YaraMatch] = []

        for rule in scan_results.matching_rules:
            meta = dict(rule.metadata)
            category = str(meta.get("category", "Malware"))
            severity = str(meta.get("severity", "high")).lower()
            matched_ids = [p.identifier for p in rule.patterns]
            matches.append(
                YaraMatch(
                    rule_name=rule.identifier,
                    namespace=rule.namespace,
                    category=category,
                    severity=severity,
                    target_name=target_name,
                    matched_strings=matched_ids,
                )
            )
        return matches

    def scan_file(self, file_path: Union[str, Path]) -> List[YaraMatch]:
        """Scans a file on disk against compiled YARA-X rules."""
        p = Path(file_path)
        return self.scan_bytes(p.read_bytes(), target_name=str(p))

    def to_normalized_events(self, matches: List[YaraMatch], timestamp_utc: str = "") -> List[NormalizedEvent]:
        return [
            NormalizedEvent(
                timestamp_utc=timestamp_utc,
                source_artifact="YARA-X",
                event_type=f"YARA_MATCH_{m.category.upper()}",
                description=f"[{m.severity.upper()}] {m.rule_name} matched {m.target_name}",
                file_path=m.target_name,
                suspicion_score=_SEVERITY_SCORES.get(m.severity, 75.0),
                metadata={
                    "rule_name": m.rule_name,
                    "category": m.category,
                    "severity": m.severity,
                    "matched_strings": m.matched_strings,
                },
            )
            for m in matches
        ]
