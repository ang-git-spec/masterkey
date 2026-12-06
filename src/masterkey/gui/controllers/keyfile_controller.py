"""Keyfile controller."""

from __future__ import annotations

from pathlib import Path

from masterkey.gui.formatting import safe_error_message
from masterkey.gui.services import backup_service
from masterkey.keyfile.format import Keyfile


class KeyfileController:
    def export(self, keyfile: Keyfile, destination: str) -> tuple[bool, str]:
        try:
            backup_service.export_keyfile_bytes(keyfile, Path(destination))
            return True, "Keyfile exported."
        except Exception as exc:
            return False, safe_error_message(exc)

    def import_verify(self, path: str) -> tuple[bool, Keyfile | None, str]:
        try:
            return (
                True,
                backup_service.import_keyfile(Path(path)),
                "Keyfile loaded and integrity-checked.",
            )
        except Exception as exc:
            return False, None, safe_error_message(exc)
