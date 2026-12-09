"""Backup view."""

from __future__ import annotations

try:
    from PySide6.QtWidgets import (
        QFileDialog,
        QHBoxLayout,
        QLabel,
        QLineEdit,
        QPushButton,
        QVBoxLayout,
        QWidget,
    )
except ModuleNotFoundError as exc:  # pragma: no cover
    raise RuntimeError("PySide6 is required for the MasterKey desktop GUI.") from exc


class BackupView(QWidget):
    """Widget for backup creation, verification, and restore."""

    def __init__(self) -> None:
        """Build the backup form."""
        super().__init__()
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("<h3>Backup / Restore</h3>"))
        self.path = QLineEdit()
        self.path.setPlaceholderText(
            "Backup file path (blank = default; type a path to create it there)"
        )
        self.path.setToolTip(
            "Leave blank to create a backup in the default backups directory, "
            "type a file path to create it there, or use Browse to select an "
            "existing backup to verify or restore."
        )
        browse = QPushButton("Browse")
        browse.setToolTip("Select an existing backup file to verify or restore.")
        browse.clicked.connect(self._browse)
        row0 = QHBoxLayout()
        row0.addWidget(self.path)
        row0.addWidget(browse)
        layout.addLayout(row0)
        row = QHBoxLayout()
        self.create_button = QPushButton("Create Backup")
        self.verify_button = QPushButton("Verify Backup")
        self.restore_button = QPushButton("Restore Backup")
        row.addWidget(self.create_button)
        row.addWidget(self.verify_button)
        row.addWidget(self.restore_button)
        layout.addLayout(row)
        self.message = QLabel("")
        layout.addWidget(self.message)
        layout.addStretch(1)

    def _browse(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select backup file")
        if path:
            self.path.setText(path)
