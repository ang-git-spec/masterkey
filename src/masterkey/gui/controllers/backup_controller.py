"""Backup controller."""

from __future__ import annotations

from pathlib import Path

from masterkey.gui.formatting import safe_error_message
from masterkey.gui.services import backup_service
from masterkey.gui.state import AppState
from masterkey.keyfile.format import Keyfile
from masterkey.secrets import Passphrase


class BackupController:
    def __init__(self, state: AppState) -> None:
        self.state = state

    def create(self) -> tuple[bool, str]:
        try:
            if not self.state.vault_session:
                return False, "Vault is locked."
            info = backup_service.create(self.state.vault_session)
            return True, f"Backup created: {getattr(info, 'path', info)}"
        except Exception as exc:
            return False, safe_error_message(exc)

    def verify(
        self, backup_path: str, keyfile: Keyfile, passphrase: Passphrase
    ) -> tuple[bool, str]:
        try:
            info = backup_service.verify(Path(backup_path), keyfile, passphrase)
            return True, f"Backup verified: {getattr(info, 'backup_id', 'ok')}"
        except Exception as exc:
            return False, safe_error_message(exc)

    def restore(self, backup_path: str, confirmed: bool) -> tuple[bool, str]:
        try:
            if not self.state.vault_session:
                return False, "Vault is locked."
            backup_service.restore(self.state.vault_session, Path(backup_path), confirmed=confirmed)
            return True, "Backup restored."
        except Exception as exc:
            return False, safe_error_message(exc)
