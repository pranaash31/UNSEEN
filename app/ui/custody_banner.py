"""
Persistent Classification & Custody Banner
Subsystem 7: NIA Investigator Command Center UI (SIH1744 / NIA)

Displays:
- RESTRICTED // LAW ENFORCEMENT SENSITIVE classification tag
- Active NIA Case / FIR ID
- Live [SHA-256 INTEGRITY VERIFIED] lock indicator
- Synchronized UTC + IST digital clocks
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel

from .theme import SOVEREIGN_PALETTE

IST_TIMEZONE = timezone(timedelta(hours=5, minutes=30))


class ClassificationCustodyBanner(QFrame):
    """Persistent top command-center banner for NIA case & integrity status."""

    def __init__(self, case_id: str = "NIA/RC-01/2026/NIA/DLI", parent=None):
        super().__init__(parent)
        self.setObjectName("CustodyBanner")
        self.setFixedHeight(44)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(12, 4, 12, 4)
        layout.setSpacing(14)

        # 1. Classification Tag
        self.classification_label = QLabel("RESTRICTED // LAW ENFORCEMENT SENSITIVE")
        self.classification_label.setStyleSheet(
            f"background-color: {SOVEREIGN_PALETTE['amber']}; color: #0D1117; "
            f"font-weight: 700; padding: 3px 8px; border-radius: {SOVEREIGN_PALETTE['radius']};"
        )
        layout.addWidget(self.classification_label)

        # 2. Active Case / FIR ID
        self.case_label = QLabel()
        self.case_label.setStyleSheet(f"color: {SOVEREIGN_PALETTE['text_primary']}; font-weight: 600;")
        self.set_case_id(case_id)
        layout.addWidget(self.case_label)

        layout.addStretch(1)

        # 3. Live Integrity Lock Indicator
        self.integrity_badge = QLabel()
        self.set_integrity_status(True)
        layout.addWidget(self.integrity_badge)

        # 4. Synchronized UTC + IST Digital Clocks
        self.clock_label = QLabel()
        self.clock_label.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self.clock_label.setStyleSheet(
            f"color: {SOVEREIGN_PALETTE['text_muted']}; font-family: monospace; font-size: 12px;"
        )
        layout.addWidget(self.clock_label)

        self._timer = QTimer(self)
        self._timer.timeout.connect(self.refresh_clocks)
        self._timer.start(1000)
        self.refresh_clocks()

    def set_case_id(self, case_id: str) -> None:
        self.case_label.setText(f"CASE / FIR: {case_id}")

    def set_integrity_status(self, is_verified: bool) -> None:
        if is_verified:
            self.integrity_badge.setText("[SHA-256 INTEGRITY VERIFIED]")
            bg = SOVEREIGN_PALETTE["emerald"]
        else:
            self.integrity_badge.setText("[TAMPER ALERT // COMPROMISED]")
            bg = SOVEREIGN_PALETTE["crimson"]
        self.integrity_badge.setStyleSheet(
            f"background-color: {bg}; color: #FFFFFF; font-weight: 700; "
            f"padding: 3px 8px; border-radius: {SOVEREIGN_PALETTE['radius']};"
        )

    def refresh_clocks(self) -> None:
        now_utc = datetime.now(timezone.utc)
        now_ist = now_utc.astimezone(IST_TIMEZONE)
        self.clock_label.setText(
            f"UTC {now_utc.strftime('%H:%M:%S')}  |  IST {now_ist.strftime('%H:%M:%S')}"
        )
