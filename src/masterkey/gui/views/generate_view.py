"""Password generation view (transient display only)."""

from __future__ import annotations

try:
    from PySide6.QtWidgets import QHBoxLayout, QLabel, QLineEdit, QPushButton, QVBoxLayout, QWidget
except ModuleNotFoundError as exc:  # pragma: no cover
    raise RuntimeError("PySide6 is required for the MasterKey desktop GUI.") from exc


class GenerateView(QWidget):
    """Widget for generating, copying, and clearing a transient password."""

    def __init__(self) -> None:
        """Build the generation form."""
        super().__init__()
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("<h3>Generate Password</h3>"))
        self.profile_id = QLineEdit()
        self.profile_id.setPlaceholderText("Profile ID")
        layout.addWidget(self.profile_id)
        row = QHBoxLayout()
        self.generate_button = QPushButton("Generate")
        self.copy_button = QPushButton("Copy")
        self.clear_button = QPushButton("Clear")
        row.addWidget(self.generate_button)
        row.addWidget(self.copy_button)
        row.addWidget(self.clear_button)
        layout.addLayout(row)
        self.output = QLineEdit()
        self.output.setReadOnly(True)
        self.output.setPlaceholderText("Generated password (transient)")
        layout.addWidget(self.output)
        self.message = QLabel("")
        layout.addWidget(self.message)
