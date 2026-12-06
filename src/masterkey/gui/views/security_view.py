"""Security settings view."""

from __future__ import annotations

try:
    from PySide6.QtWidgets import QFormLayout, QLabel, QPushButton, QSpinBox, QVBoxLayout, QWidget
except ModuleNotFoundError as exc:  # pragma: no cover
    raise RuntimeError("PySide6 is required for the MasterKey desktop GUI.") from exc


class SecurityView(QWidget):
    """Widget for editing clipboard, lock, and reveal timeouts."""

    def __init__(self) -> None:
        """Build the security settings form."""
        super().__init__()
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("<h3>Security Settings</h3>"))
        form = QFormLayout()
        self.clipboard_clear_seconds = QSpinBox()
        self.clipboard_clear_seconds.setRange(0, 3600)
        self.clipboard_clear_seconds.setValue(30)
        self.lock_timeout_seconds = QSpinBox()
        self.lock_timeout_seconds.setRange(0, 86400)
        self.lock_timeout_seconds.setValue(300)
        self.reveal_timeout_seconds = QSpinBox()
        self.reveal_timeout_seconds.setRange(0, 3600)
        self.reveal_timeout_seconds.setValue(15)
        form.addRow("Clipboard clear seconds (0 disables)", self.clipboard_clear_seconds)
        form.addRow("Lock timeout seconds (0 disables)", self.lock_timeout_seconds)
        form.addRow("Reveal timeout seconds (0 manual hide)", self.reveal_timeout_seconds)
        layout.addLayout(form)
        self.save_button = QPushButton("Save settings")
        layout.addWidget(self.save_button)
        self.message = QLabel("")
        layout.addWidget(self.message)
