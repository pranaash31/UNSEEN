"""Tests for View 2 — Executive Triage Overview (app/ui/triage_overview.py)."""

from __future__ import annotations

from PySide6.QtWidgets import QApplication

from app.ui.triage_overview import ExecutiveTriageOverview


def _app() -> QApplication:
    return QApplication.instance() or QApplication([])


def test_kpi_strip_updates() -> None:
    _app()
    view = ExecutiveTriageOverview()
    view.set_kpis(
        total_artifacts=125400,
        critical_anomalies=18,
        ioc_hits=7,
        timestomped_files=3,
    )
    assert view.total_artifacts_card.value_label.text() == "125,400"
    assert view.critical_anomalies_card.value_label.text() == "18"
    assert view.ioc_hits_card.value_label.text() == "7"
    assert view.timestomped_card.value_label.text() == "3"


def test_leads_capped_at_15_and_mitre_heatmap() -> None:
    _app()
    view = ExecutiveTriageOverview()

    leads = [
        {
            "tps": 95 - i,
            "artifact": f"payload_{i}.exe",
            "tactic": "Execution",
            "rationale": f"Reason {i}",
        }
        for i in range(20)
    ]
    view.populate_leads(leads)
    assert view.leads_table.rowCount() == 15
    assert view.leads_table.item(0, 0).text() == "95"
    assert view.leads_table.item(14, 1).text() == "payload_14.exe"

    view.populate_mitre_heatmap({"Execution": 6, "Persistence": 2, "Exfiltration": 0})
    assert len(view._mitre_cells) == 3
    assert "Execution\n(6)" in view._mitre_cells["Execution"].text()

    view.set_attack_narrative("01:14 IST — winword.exe spawned powershell.exe.")
    assert "powershell.exe" in view.narrative_view.toPlainText()
