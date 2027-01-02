"""View 2 — Executive Triage Overview (PySide6).

Provides:
- High-level KPI strip: Total Artifacts, Critical AI Anomalies, IOC Hits,
  Timestomped Files.
- Top 15 AI-Ranked Leads queue.
- MITRE ATT&CK tactic heatmap.
- Auto-generated chronological attack narrative.
"""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QVBoxLayout,
    QWidget,
)


class _KpiCard(QFrame):
    """Single KPI metric card in the executive strip."""

    def __init__(self, title: str, accent: str = "#2563EB", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.setStyleSheet(
            "QFrame {"
            " background-color: #161B22;"
            " border: 1px solid #30363D;"
            " border-radius: 4px;"
            " padding: 10px;"
            "}"
        )
        layout = QVBoxLayout(self)
        layout.setSpacing(4)

        self.title_label = QLabel(title.upper())
        self.title_label.setStyleSheet("color: #8B949E; font-size: 11px; font-weight: 600;")

        self.value_label = QLabel("0")
        self.value_label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self.value_label.setStyleSheet(f"color: {accent}; font-size: 22px; font-weight: 700;")

        layout.addWidget(self.title_label)
        layout.addWidget(self.value_label)

    def set_value(self, value: int) -> None:
        """Update the displayed integer metric."""
        self.value_label.setText(f"{value:,}")


class ExecutiveTriageOverview(QWidget):
    """View 2 — Executive Triage Overview."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("ExecutiveTriageOverview")

        self._root_layout = QVBoxLayout(self)
        self._root_layout.setContentsMargins(16, 16, 16, 16)
        self._root_layout.setSpacing(12)

        title = QLabel("EXECUTIVE TRIAGE OVERVIEW")
        title.setStyleSheet(
            "color: #E6EDF3; font-size: 15px; font-weight: 700; letter-spacing: 0.6px;"
        )
        self._root_layout.addWidget(title)

        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(10)

        self.total_artifacts_card = _KpiCard("Total Artifacts", "#E6EDF3")
        self.critical_anomalies_card = _KpiCard("Critical AI Anomalies", "#DC2626")
        self.ioc_hits_card = _KpiCard("IOC Hits", "#D97706")
        self.timestomped_card = _KpiCard("Timestomped Files", "#2563EB")

        for card in (
            self.total_artifacts_card,
            self.critical_anomalies_card,
            self.ioc_hits_card,
            self.timestomped_card,
        ):
            kpi_row.addWidget(card, stretch=1)

        self._root_layout.addLayout(kpi_row)

    def set_kpis(
        self,
        total_artifacts: int = 0,
        critical_anomalies: int = 0,
        ioc_hits: int = 0,
        timestomped_files: int = 0,
    ) -> None:
        """Update all four executive KPI cards."""
        self.total_artifacts_card.set_value(total_artifacts)
        self.critical_anomalies_card.set_value(critical_anomalies)
        self.ioc_hits_card.set_value(ioc_hits)
        self.timestomped_card.set_value(timestomped_files)
