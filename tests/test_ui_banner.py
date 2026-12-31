"""
Unit Tests for Persistent Classification & Custody Banner (PySide6)
Subsystem 7: NIA Investigator Command Center UI (SIH1744 / NIA)
"""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from app.ui.custody_banner import ClassificationCustodyBanner
from app.ui.theme import SOVEREIGN_PALETTE


def test_classification_custody_banner():
    app = QApplication.instance() or QApplication([])
    _ = app

    banner = ClassificationCustodyBanner(case_id="NIA/RC-99/2026")
    assert banner.classification_label.text() == "RESTRICTED // LAW ENFORCEMENT SENSITIVE"
    assert "NIA/RC-99/2026" in banner.case_label.text()
    assert banner.integrity_badge.text() == "[SHA-256 INTEGRITY VERIFIED]"
    assert "UTC" in banner.clock_label.text()
    assert "IST" in banner.clock_label.text()
    assert SOVEREIGN_PALETTE["canvas"] == "#0D1117"

    banner.set_case_id("NIA/RC-100/2026")
    assert "NIA/RC-100/2026" in banner.case_label.text()

    banner.set_integrity_status(False)
    assert banner.integrity_badge.text() == "[TAMPER ALERT // COMPROMISED]"
