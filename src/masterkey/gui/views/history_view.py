"""Profile history view."""

from __future__ import annotations

try:
    from PySide6.QtWidgets import QLabel, QListWidget, QVBoxLayout, QWidget
except ModuleNotFoundError as exc:  # pragma: no cover
    raise RuntimeError("PySide6 is required for the MasterKey desktop GUI.") from exc


class HistoryView(QWidget):
    """Widget listing a profile's derivation-relevant history."""

    def __init__(self) -> None:
        """Build the history view."""
        super().__init__()
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("<h3>Profile History</h3>"))
        self.list = QListWidget()
        layout.addWidget(self.list)
        self.message = QLabel("")
        layout.addWidget(self.message)
