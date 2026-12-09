"""Keyfile controller."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from masterkey.gui.formatting import safe_error_message
from masterkey.gui.services import backup_service
from masterkey.keyfile.format import Keyfile
from masterkey.keyfile.service import create_keyfile
from masterkey.secrets import Passphrase

if TYPE_CHECKING:
    from masterkey.vault.service import VaultSession


class KeyfileController:
    """Coordinate keyfile creation, export, and import verification."""

    def create(self, passphrase_text: str, destination: str) -> tuple[bool, str]:
        """Create and verify a new keyfile at ``destination``.

        Refuses to overwrite an existing path and requires the destination's parent
        directory to already exist. The core writes the keyfile atomically with mode
        ``0600`` and verifies it before returning.

        Parameters:
            passphrase_text: Raw passphrase input; validated by ``Passphrase``.
            destination: Destination file path for the new keyfile.

        Returns:
            ``(True, message)`` on success or ``(False, message)`` on any failure.
        """
        text = destination.strip()
        if not text:
            return False, "Select a keyfile destination path."
        target = Path(text)
        try:
            if target.exists():
                return False, "Keyfile already exists. Choose a new path."
            if not target.parent.is_dir():
                return False, "The keyfile folder does not exist."
            passphrase = Passphrase.from_text(passphrase_text)
            create_keyfile(passphrase, target)
            return True, "Keyfile created and verified."
        except Exception as exc:
            return False, safe_error_message(exc)

    def export(self, keyfile: Keyfile, destination: str) -> tuple[bool, str]:
        """Export exact keyfile bytes to ``destination``.

        Parameters:
            keyfile: The keyfile to export.
            destination: Destination file path.

        Returns:
            ``(True, message)`` on success or ``(False, message)`` on any failure.
        """
        try:
            backup_service.export_keyfile_bytes(keyfile, Path(destination))
            return True, "Keyfile exported."
        except Exception as exc:
            return False, safe_error_message(exc)

    def export_session(self, session: VaultSession, destination: str) -> tuple[bool, str]:
        """Export the active session keyfile to ``destination``.

        Parameters:
            session: The unlocked vault session.
            destination: Destination file path. Its parent directory must already
                exist; an existing directory is rejected.

        Returns:
            ``(True, message)`` on success or ``(False, message)`` on any failure.
        """
        try:
            target = Path(destination)
            if target.exists() and target.is_dir():
                return False, "Destination is a directory."
            if not target.parent.is_dir():
                return False, "The keyfile folder does not exist."
            backup_service.export_session_keyfile(session, target)
            return True, "Keyfile exported."
        except Exception as exc:
            return False, safe_error_message(exc)

    def import_verify(self, path: str) -> tuple[bool, Keyfile | None, str]:
        """Load and integrity-check a keyfile without a passphrase.

        Parameters:
            path: Path to the keyfile.

        Returns:
            ``(True, keyfile, message)`` on success or ``(False, None, message)``.
        """
        try:
            return (
                True,
                backup_service.import_keyfile(Path(path)),
                "Keyfile loaded and integrity-checked.",
            )
        except Exception as exc:
            return False, None, safe_error_message(exc)
