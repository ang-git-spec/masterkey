"""Backup controller."""

from __future__ import annotations

from pathlib import Path

from masterkey.gui.formatting import safe_error_message
from masterkey.gui.services import backup_service
from masterkey.gui.state import AppState
from masterkey.keyfile.format import Keyfile
from masterkey.secrets import Passphrase


class BackupController:
    """Coordinate backup creation, verification, and restore."""

    def __init__(self, state: AppState) -> None:
        """Initialize the controller.

        Parameters:
            state: Shared application state holding the current vault session.
        """
        self.state = state

    def create(self, destination: str | None = None) -> tuple[bool, str]:
        """Create a backup of the current vault session.

        Parameters:
            destination: Optional explicit backup file path. When blank or omitted the
                default backup directory is used. A directory target or a missing parent
                directory is rejected without writing anything.

        Returns:
            ``(True, message)`` on success or ``(False, message)`` on any failure.
        """
        try:
            if not self.state.vault_session:
                return False, "Vault is locked."
            target = (destination or "").strip()
            if target:
                path = Path(target)
                if path.exists() and path.is_dir():
                    return False, "Destination is a directory."
                if not path.parent.is_dir():
                    return False, "The backup folder does not exist."
                info = backup_service.create(self.state.vault_session, path)
            else:
                info = backup_service.create(self.state.vault_session)
            return True, f"Backup created: {getattr(info, 'path', info)}"
        except Exception as exc:
            return False, safe_error_message(exc)

    def verify(
        self, backup_path: str, keyfile: Keyfile, passphrase: Passphrase
    ) -> tuple[bool, str]:
        """Verify a backup without applying it.

        Parameters:
            backup_path: Path to the backup file.
            keyfile: The keyfile used to derive the backup key.
            passphrase: The master passphrase.

        Returns:
            ``(True, message)`` on success or ``(False, message)`` on any failure.
        """
        try:
            info = backup_service.verify(Path(backup_path), keyfile, passphrase)
            return True, f"Backup verified: {getattr(info, 'backup_id', 'ok')}"
        except Exception as exc:
            return False, safe_error_message(exc)

    def verify_with_session(self, backup_path: str) -> tuple[bool, str]:
        """Verify a backup with the unlocked session's two secrets.

        Verification does not apply the backup or modify the live vault or marker.

        Parameters:
            backup_path: Path to the backup file.

        Returns:
            ``(True, message)`` on success or ``(False, message)`` on any failure.
        """
        try:
            if not self.state.vault_session:
                return False, "Vault is locked."
            info = backup_service.verify_session(self.state.vault_session, Path(backup_path))
            return True, f"Backup verified: {info.backup_id}"
        except Exception as exc:
            return False, safe_error_message(exc)

    def restore(self, backup_path: str, confirmed: bool) -> tuple[bool, str]:
        """Restore a backup into the current vault session after confirmation.

        Parameters:
            backup_path: Path to the backup file.
            confirmed: Explicit user confirmation for the destructive restore.

        Returns:
            ``(True, message)`` on success or ``(False, message)`` on any failure.
        """
        try:
            if not self.state.vault_session:
                return False, "Vault is locked."
            backup_service.restore(self.state.vault_session, Path(backup_path), confirmed=confirmed)
            return True, "Backup restored."
        except Exception as exc:
            return False, safe_error_message(exc)
