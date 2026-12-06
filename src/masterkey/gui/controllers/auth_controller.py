"""Authentication controller."""

from __future__ import annotations

from pathlib import Path

from masterkey.gui.formatting import safe_error_code, safe_error_message
from masterkey.gui.services import auth_service, vault_service
from masterkey.gui.state import AppState
from masterkey.secrets import Passphrase


class AuthController:
    """Coordinate keyfile verification, vault unlocking, creation, and locking."""

    def __init__(self, state: AppState) -> None:
        """Initialize the controller.

        Parameters:
            state: Shared application state updated by each operation.
        """
        self.state = state

    def unlock(self, passphrase_text: str, keyfile_path: str) -> tuple[bool, str]:
        """Verify both secrets and unlock the vault.

        Parameters:
            passphrase_text: Raw passphrase input; validated by ``Passphrase``.
            keyfile_path: Path to the keyfile to load and verify.

        Returns:
            ``(True, message)`` on success or ``(False, message)`` on any failure.
        """
        try:
            passphrase = Passphrase.from_text(passphrase_text)
            keyfile = auth_service.load_verified_keyfile(Path(keyfile_path))
            result = auth_service.verify(keyfile, passphrase)
            if not result.ok:
                self.state.last_error_code = (
                    result.verification.error if result.verification else None
                )
                self.state.clear_sensitive()
                return False, result.message
            paths = vault_service.get_paths()
            session = vault_service.unlock_vault(paths, keyfile, passphrase)
            self.state.vault_session = session
            self.state.vault_path = str(paths.vault_path)
            self.state.status_message = "Unlocked."
            return True, "Vault unlocked."
        except Exception as exc:
            self.state.last_error_code = safe_error_code(exc)
            self.state.clear_sensitive()
            return False, safe_error_message(exc)

    def create_vault(self, passphrase_text: str, keyfile_path: str) -> tuple[bool, str]:
        """Verify both secrets and create a new vault.

        Parameters:
            passphrase_text: Raw passphrase input; validated by ``Passphrase``.
            keyfile_path: Path to the keyfile to load and verify.

        Returns:
            ``(True, message)`` on success or ``(False, message)`` on any failure.
        """
        try:
            passphrase = Passphrase.from_text(passphrase_text)
            keyfile = auth_service.load_verified_keyfile(Path(keyfile_path))
            result = auth_service.verify(keyfile, passphrase)
            if not result.ok:
                self.state.last_error_code = (
                    result.verification.error if result.verification else None
                )
                self.state.clear_sensitive()
                return False, result.message
            paths = vault_service.get_paths()
            session = vault_service.create_vault(paths, keyfile, passphrase)
            self.state.vault_session = session
            self.state.vault_path = str(paths.vault_path)
            self.state.status_message = "Vault created and unlocked."
            return True, "Vault created and unlocked."
        except Exception as exc:
            self.state.last_error_code = safe_error_code(exc)
            self.state.clear_sensitive()
            return False, safe_error_message(exc)

    def lock(self) -> None:
        """Lock the vault session and clear sensitive application state."""
        vault_service.lock_vault(self.state.vault_session)
        self.state.clear_sensitive()
