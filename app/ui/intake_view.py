"""View 1 — Case Intake & Vault Screen (PySide6).

Provides:
- ``ImageDropZone``: Drag-and-drop + file-picker widget for ``.dd``, ``.raw``,
  ``.img``, ``.E01``, ``.Ex01`` forensic images.
- ``CaseIntakeView``: Formal case registration form (Case No., Officer Badge ID,
  Examiner ID, Exhibit Serial), live MB/s hashing throughput bar, partition
  layout table, and Merkle Genesis Block status indicator.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable, Sequence

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QDragEnterEvent, QDropEvent
from PySide6.QtWidgets import (
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

SUPPORTED_IMAGE_EXTENSIONS = (".dd", ".raw", ".img", ".e01", ".ex01")


class ImageDropZone(QFrame):
    """Drag-and-drop forensic image picker supporting raw and E01 containers."""

    image_selected = Signal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("ImageDropZone")
        self.setAcceptDrops(True)
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.setStyleSheet(
            "QFrame#ImageDropZone {"
            " background-color: #161B22;"
            " border: 1px dashed #30363D;"
            " border-radius: 4px;"
            " padding: 14px;"
            "}"
        )

        self._selected_path: str = ""

        layout = QVBoxLayout(self)
        layout.setSpacing(8)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.prompt_label = QLabel(
            "Drop Forensic Image (.dd, .raw, .img, .E01, .Ex01) or Browse"
        )
        self.prompt_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.prompt_label.setStyleSheet("color: #E6EDF3; font-weight: 600;")

        self.path_label = QLabel("No image selected")
        self.path_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.path_label.setStyleSheet("color: #8B949E; font-size: 12px;")

        self.browse_button = QPushButton("Select Evidence Image...")
        self.browse_button.clicked.connect(self._open_file_dialog)

        layout.addWidget(self.prompt_label)
        layout.addWidget(self.path_label)
        layout.addWidget(self.browse_button, alignment=Qt.AlignmentFlag.AlignCenter)

    @property
    def selected_path(self) -> str:
        """Return the currently selected forensic image path."""
        return self._selected_path

    def set_image_path(self, path: str) -> None:
        """Set the selected image path and emit ``image_selected``."""
        self._selected_path = path
        self.path_label.setText(path if path else "No image selected")
        if path:
            self.image_selected.emit(path)

    def _open_file_dialog(self) -> None:
        selected, _ = QFileDialog.getOpenFileName(
            self,
            "Select Forensic Image",
            "",
            "Forensic Images (*.dd *.raw *.img *.E01 *.Ex01);;All Files (*)",
        )
        if selected:
            self.set_image_path(selected)

    @staticmethod
    def _extract_valid_path(urls: Iterable) -> str | None:
        for url in urls:
            local = url.toLocalFile()
            if local and Path(local).suffix.lower() in SUPPORTED_IMAGE_EXTENSIONS:
                return local
        return None

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:  # noqa: N802
        if event.mimeData().hasUrls() and self._extract_valid_path(
            event.mimeData().urls()
        ):
            event.acceptProposedAction()
        else:
            event.ignore()

    def dropEvent(self, event: QDropEvent) -> None:  # noqa: N802
        if event.mimeData().hasUrls():
            valid = self._extract_valid_path(event.mimeData().urls())
            if valid:
                self.set_image_path(valid)
                event.acceptProposedAction()
                return
        event.ignore()


class CaseIntakeView(QWidget):
    """View 1 — Case Intake & Vault Screen."""

    intake_requested = Signal(dict)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("CaseIntakeView")

        self._root_layout = QVBoxLayout(self)
        self._root_layout.setContentsMargins(16, 16, 16, 16)
        self._root_layout.setSpacing(12)

        title = QLabel("CASE INTAKE & CRYPTOGRAPHIC VAULT")
        title.setStyleSheet(
            "color: #E6EDF3; font-size: 15px; font-weight: 700; letter-spacing: 0.6px;"
        )
        self._root_layout.addWidget(title)

        form_frame = QFrame()
        form_frame.setStyleSheet(
            "background-color: #161B22; border: 1px solid #30363D; border-radius: 4px;"
        )
        form_layout = QFormLayout(form_frame)
        form_layout.setContentsMargins(12, 12, 12, 12)
        form_layout.setSpacing(8)

        self.case_no_input = QLineEdit()
        self.case_no_input.setPlaceholderText("e.g. NIA-2026-0412")
        self.officer_badge_input = QLineEdit()
        self.officer_badge_input.setPlaceholderText("e.g. NIA-IO-1042")
        self.examiner_id_input = QLineEdit()
        self.examiner_id_input.setPlaceholderText("e.g. NIA-FE-208")
        self.exhibit_serial_input = QLineEdit()
        self.exhibit_serial_input.setPlaceholderText("e.g. EXH-HDD-001")

        form_layout.addRow("Case No.:", self.case_no_input)
        form_layout.addRow("Officer Badge ID:", self.officer_badge_input)
        form_layout.addRow("Examiner ID:", self.examiner_id_input)
        form_layout.addRow("Exhibit Serial:", self.exhibit_serial_input)

        self._root_layout.addWidget(form_frame)

        self.drop_zone = ImageDropZone()
        self._root_layout.addWidget(self.drop_zone)

        action_row = QHBoxLayout()
        self.start_intake_button = QPushButton("Initialize Vault & Verify Image")
        self.start_intake_button.clicked.connect(self._emit_intake_requested)

        self.genesis_status_label = QLabel("MERKLE GENESIS: PENDING")
        self.genesis_status_label.setStyleSheet(
            "color: #D97706; font-weight: 700; padding: 4px 8px;"
            " border: 1px solid #30363D; border-radius: 4px;"
        )

        action_row.addWidget(self.start_intake_button)
        action_row.addStretch(1)
        action_row.addWidget(self.genesis_status_label)
        self._root_layout.addLayout(action_row)

        progress_row = QHBoxLayout()
        self.hash_progress_bar = QProgressBar()
        self.hash_progress_bar.setRange(0, 100)
        self.hash_progress_bar.setValue(0)
        self.throughput_label = QLabel("0.00 MB/s")
        self.throughput_label.setMinimumWidth(110)
        self.throughput_label.setAlignment(
            Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
        )
        self.throughput_label.setStyleSheet("color: #8B949E; font-weight: 600;")

        progress_row.addWidget(self.hash_progress_bar, stretch=1)
        progress_row.addWidget(self.throughput_label)
        self._root_layout.addLayout(progress_row)

        self.partition_table = QTableWidget(0, 6)
        self.partition_table.setHorizontalHeaderLabels(
            ["Slot", "Description", "Filesystem", "Start Sector", "Size (Bytes)", "Allocated"]
        )
        self.partition_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.partition_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._root_layout.addWidget(self.partition_table)

    def update_progress(self, pct: float, throughput_mb_s: float) -> None:
        """Update the hashing progress bar and live MB/s throughput label."""
        clamped = max(0, min(100, int(round(pct))))
        self.hash_progress_bar.setValue(clamped)
        self.throughput_label.setText(f"{throughput_mb_s:.2f} MB/s")

    def set_genesis_status(self, sealed: bool, block_hash: str = "") -> None:
        """Update the Merkle Genesis Block status badge."""
        if sealed:
            short_hash = block_hash[:12] if block_hash else "SEALED"
            self.genesis_status_label.setText(f"MERKLE GENESIS: SEALED ({short_hash})")
            self.genesis_status_label.setStyleSheet(
                "color: #059669; font-weight: 700; padding: 4px 8px;"
                " border: 1px solid #059669; border-radius: 4px;"
            )
        else:
            self.genesis_status_label.setText("MERKLE GENESIS: PENDING")
            self.genesis_status_label.setStyleSheet(
                "color: #D97706; font-weight: 700; padding: 4px 8px;"
                " border: 1px solid #30363D; border-radius: 4px;"
            )

    def populate_partitions(self, partitions: Sequence[Any]) -> None:
        """Populate the partition layout table from PartitionInfo objects or dicts."""
        self.partition_table.setRowCount(len(partitions))
        for row, part in enumerate(partitions):
            getter = part.get if isinstance(part, dict) else lambda k: getattr(part, k)
            values = [
                str(getter("slot")),
                str(getter("description")),
                str(getter("filesystem_type")),
                str(getter("start_sector")),
                str(getter("size_bytes")),
                "Yes" if getter("is_allocated") else "No",
            ]
            for col, val in enumerate(values):
                self.partition_table.setItem(row, col, QTableWidgetItem(val))

    def registration_data(self) -> dict[str, str]:
        """Return the current case registration form values."""
        return {
            "case_no": self.case_no_input.text().strip(),
            "officer_badge_id": self.officer_badge_input.text().strip(),
            "examiner_id": self.examiner_id_input.text().strip(),
            "exhibit_serial": self.exhibit_serial_input.text().strip(),
            "image_path": self.drop_zone.selected_path,
        }

    def _emit_intake_requested(self) -> None:
        self.intake_requested.emit(self.registration_data())
