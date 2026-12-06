"""Profiles view."""

from __future__ import annotations

try:
    from PySide6.QtWidgets import (
        QHBoxLayout,
        QLabel,
        QLineEdit,
        QListWidget,
        QPushButton,
        QVBoxLayout,
        QWidget,
    )
except ModuleNotFoundError as exc:  # pragma: no cover
    raise RuntimeError("PySide6 is required for the MasterKey desktop GUI.") from exc

from masterkey.gui.widgets.policy_form import PolicyForm


class ProfilesView(QWidget):
    """Widget for listing and managing stored profiles and their policies."""

    def __init__(self) -> None:
        """Build the profiles view."""
        super().__init__()
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("<h3>Profiles</h3>"))
        self.list = QListWidget()
        layout.addWidget(self.list)
        self.service = QLineEdit()
        self.service.setPlaceholderText("Service")
        self.account = QLineEdit()
        self.account.setPlaceholderText("Account")
        layout.addWidget(self.service)
        layout.addWidget(self.account)
        layout.addWidget(QLabel("Policy"))
        self.policy_form = PolicyForm()
        layout.addWidget(self.policy_form)
        row = QHBoxLayout()
        self.add_button = QPushButton("Add")
        self.update_button = QPushButton("Update")
        self.remove_button = QPushButton("Remove")
        row.addWidget(self.add_button)
        row.addWidget(self.update_button)
        row.addWidget(self.remove_button)
        layout.addLayout(row)
        self.message = QLabel("")
        layout.addWidget(self.message)
