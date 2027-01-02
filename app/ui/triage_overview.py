"""View 2 — Executive Triage Overview (PySide6).

Provides:
- High-level KPI strip: Total Artifacts, Critical AI Anomalies, IOC Hits,
  Timestomped Files.
- Top 15 AI-Ranked Leads queue.
- MITRE ATT&CK tactic heatmap.
- Auto-generated chronological attack narrative.
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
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

        leads_label = QLabel("TOP 15 AI-RANKED LEADS")
        leads_label.setStyleSheet("color: #E6EDF3; font-size: 12px; font-weight: 700;")
        self._root_layout.addWidget(leads_label)

        self.leads_table = QTableWidget(0, 4)
        self.leads_table.setHorizontalHeaderLabels(
            ["TPS", "Artifact / Process", "MITRE Tactic", "AI Rationale"]
        )
        self.leads_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.leads_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._root_layout.addWidget(self.leads_table)

        bottom_row = QHBoxLayout()
        bottom_row.setSpacing(12)

        heatmap_frame = QFrame()
        heatmap_frame.setStyleSheet(
            "background-color: #161B22; border: 1px solid #30363D; border-radius: 4px;"
        )
        heatmap_outer = QVBoxLayout(heatmap_frame)
        heatmap_outer.setContentsMargins(10, 10, 10, 10)
        heatmap_title = QLabel("MITRE ATT&CK TACTIC HEATMAP")
        heatmap_title.setStyleSheet("color: #E6EDF3; font-size: 12px; font-weight: 700; border: none;")
        heatmap_outer.addWidget(heatmap_title)

        self.mitre_grid = QGridLayout()
        self.mitre_grid.setSpacing(6)
        heatmap_outer.addLayout(self.mitre_grid)
        self._mitre_cells: dict[str, QLabel] = {}

        narrative_frame = QFrame()
        narrative_frame.setStyleSheet(
            "background-color: #161B22; border: 1px solid #30363D; border-radius: 4px;"
        )
        narrative_outer = QVBoxLayout(narrative_frame)
        narrative_outer.setContentsMargins(10, 10, 10, 10)
        narrative_title = QLabel("CHRONOLOGICAL ATTACK NARRATIVE")
        narrative_title.setStyleSheet("color: #E6EDF3; font-size: 12px; font-weight: 700; border: none;")
        narrative_outer.addWidget(narrative_title)

        self.narrative_view = QTextEdit()
        self.narrative_view.setReadOnly(True)
        self.narrative_view.setPlaceholderText("Awaiting timeline & AI correlation...")
        self.narrative_view.setStyleSheet(
            "background-color: #0D1117; color: #E6EDF3; border: 1px solid #30363D;"
        )
        narrative_outer.addWidget(self.narrative_view)

        bottom_row.addWidget(heatmap_frame, stretch=1)
        bottom_row.addWidget(narrative_frame, stretch=1)
        self._root_layout.addLayout(bottom_row)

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

    def populate_leads(self, leads: Sequence[Mapping[str, Any]]) -> None:
        """Populate the Top 15 AI-Ranked Leads queue (capped at 15 rows)."""
        top_leads = list(leads)[:15]
        self.leads_table.setRowCount(len(top_leads))
        for row, lead in enumerate(top_leads):
            values = [
                str(lead.get("tps", 0)),
                str(lead.get("artifact", "")),
                str(lead.get("tactic", "")),
                str(lead.get("rationale", "")),
            ]
            for col, val in enumerate(values):
                self.leads_table.setItem(row, col, QTableWidgetItem(val))

    def populate_mitre_heatmap(self, tactic_counts: Mapping[str, int]) -> None:
        """Render MITRE ATT&CK tactic cells with intensity based on hit count."""
        while self.mitre_grid.count():
            item = self.mitre_grid.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        self._mitre_cells.clear()

        for idx, (tactic, count) in enumerate(tactic_counts.items()):
            bg = "#1F2937" if count == 0 else ("#92400E" if count < 5 else "#991B1B")
            cell = QLabel(f"{tactic}\n({count})")
            cell.setAlignment(Qt.AlignmentFlag.AlignCenter)
            cell.setStyleSheet(
                f"background-color: {bg}; color: #E6EDF3; font-size: 11px;"
                " font-weight: 600; padding: 6px; border-radius: 4px;"
            )
            self.mitre_grid.addWidget(cell, idx // 3, idx % 3)
            self._mitre_cells[tactic] = cell

    def set_attack_narrative(self, narrative: str) -> None:
        """Set the auto-generated chronological attack narrative text."""
        self.narrative_view.setPlainText(narrative)
