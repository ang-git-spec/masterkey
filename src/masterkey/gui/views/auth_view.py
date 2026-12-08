"""Authentication view (passphrase + keyfile)."""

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


class AuthView(QWidget):
    """Widget for passphrase and keyfile entry with unlock and create actions."""

    def __init__(self) -> None:
        """Build the authentication form."""
        super().__init__()
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("<h3>Unlock / Create Vault</h3>"))
        layout.addWidget(QLabel("Both master passphrase and keyfile are required."))

        self.passphrase_input = QLineEdit()
        self.passphrase_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.passphrase_input.setPlaceholderText("Master passphrase")
        layout.addWidget(self.passphrase_input)

        toggle_row = QHBoxLayout()
        self.toggle_button = QPushButton("Show")
        self.toggle_button.clicked.connect(self._toggle_visibility)
        toggle_row.addWidget(self.toggle_button)
        toggle_row.addStretch(1)
        layout.addLayout(toggle_row)

        key_row = QHBoxLayout()
        self.keyfile_input = QLineEdit()
        self.keyfile_input.setPlaceholderText("Keyfile path")
        browse = QPushButton("Browse")
        browse.clicked.connect(self._browse)
        key_row.addWidget(self.keyfile_input)
        key_row.addWidget(browse)
        layout.addLayout(key_row)

        actions = QHBoxLayout()
        self.unlock_button = QPushButton("Unlock")
        self.create_button = QPushButton("Create Vault")
        self.create_keyfile_button = QPushButton("Create Keyfile")
        actions.addWidget(self.unlock_button)
        actions.addWidget(self.create_button)
        actions.addWidget(self.create_keyfile_button)
        actions.addStretch(1)
        layout.addLayout(actions)

        self.message = QLabel("")
        layout.addWidget(self.message)
        layout.addStretch(1)

    def _toggle_visibility(self) -> None:
        if self.passphrase_input.echoMode() == QLineEdit.EchoMode.Password:
            self.passphrase_input.setEchoMode(QLineEdit.EchoMode.Normal)
            self.toggle_button.setText("Hide")
        else:
            self.passphrase_input.setEchoMode(QLineEdit.EchoMode.Password)
            self.toggle_button.setText("Show")

    def _browse(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select keyfile")
        if path:
            self.keyfile_input.setText(path)

    def clear_sensitive(self) -> None:
        """Clear the passphrase input and restore masked entry."""
        self.passphrase_input.clear()
        self.passphrase_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.toggle_button.setText("Show")

    def set_message(self, text: str) -> None:
        """Show a non-secret status message.

        Parameters:
            text: Message to display.
        """
        self.message.setText(text)
