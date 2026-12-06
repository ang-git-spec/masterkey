"""Keyfile export/import view."""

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


class KeyfileView(QWidget):
    """Widget for keyfile export and import/verification."""

    def __init__(self) -> None:
        """Build the keyfile form."""
        super().__init__()
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("<h3>Keyfile Export / Import</h3>"))
        self.path = QLineEdit()
        self.path.setPlaceholderText("Keyfile path")
        browse = QPushButton("Browse")
        browse.clicked.connect(self._browse)
        row = QHBoxLayout()
        row.addWidget(self.path)
        row.addWidget(browse)
        layout.addLayout(row)
        row2 = QHBoxLayout()
        self.export_button = QPushButton("Export")
        self.import_button = QPushButton("Import/Verify")
        row2.addWidget(self.export_button)
        row2.addWidget(self.import_button)
        layout.addLayout(row2)
        self.message = QLabel("")
        layout.addWidget(self.message)
        layout.addStretch(1)

    def _browse(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select keyfile")
        if path:
            self.path.setText(path)
