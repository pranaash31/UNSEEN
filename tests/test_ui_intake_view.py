"""Tests for View 1 — Case Intake & Vault Screen (app/ui/intake_view.py)."""

from __future__ import annotations

from PySide6.QtWidgets import QApplication

from app.core.image_reader import PartitionInfo
from app.ui.intake_view import CaseIntakeView, ImageDropZone


def _app() -> QApplication:
    return QApplication.instance() or QApplication([])


def test_registration_form_and_drop_zone() -> None:
    _app()
    view = CaseIntakeView()

    view.case_no_input.setText("NIA-2026-0412")
    view.officer_badge_input.setText("NIA-IO-1042")
    view.examiner_id_input.setText("NIA-FE-208")
    view.exhibit_serial_input.setText("EXH-HDD-001")
    view.drop_zone.set_image_path("/evidence/disk01.E01")

    emitted: list[dict[str, str]] = []
    view.intake_requested.connect(emitted.append)
    view.start_intake_button.click()

    assert len(emitted) == 1
    assert emitted[0] == {
        "case_no": "NIA-2026-0412",
        "officer_badge_id": "NIA-IO-1042",
        "examiner_id": "NIA-FE-208",
        "exhibit_serial": "EXH-HDD-001",
        "image_path": "/evidence/disk01.E01",
    }


def test_progress_genesis_and_partition_table() -> None:
    _app()
    view = CaseIntakeView()

    view.update_progress(75.4, 312.5)
    assert view.hash_progress_bar.value() == 75
    assert view.throughput_label.text() == "312.50 MB/s"

    view.set_genesis_status(True, "abcdef1234567890")
    assert "SEALED (abcdef123456)" in view.genesis_status_label.text()

    partitions = [
        PartitionInfo(
            slot=0,
            description="Basic data partition",
            filesystem_type="NTFS",
            start_sector=2048,
            byte_offset=2048 * 512,
            size_bytes=1024 * 1024 * 500,
            is_allocated=True,
        ),
        PartitionInfo(
            slot=1,
            description="Unallocated",
            filesystem_type="Unknown",
            start_sector=1026048,
            byte_offset=1026048 * 512,
            size_bytes=4096,
            is_allocated=False,
        ),
    ]
    view.populate_partitions(partitions)
    assert view.partition_table.rowCount() == 2
    assert view.partition_table.item(0, 2).text() == "NTFS"
    assert view.partition_table.item(0, 5).text() == "Yes"
    assert view.partition_table.item(1, 5).text() == "No"


def test_drop_zone_extension_filter() -> None:
    _app()
    zone = ImageDropZone()
    assert zone.selected_path == ""
    zone.set_image_path("/tmp/suspect.dd")
    assert zone.selected_path == "/tmp/suspect.dd"
    assert zone.path_label.text() == "/tmp/suspect.dd"
