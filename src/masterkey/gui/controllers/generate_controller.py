"""Generate/copy controller."""

from __future__ import annotations

from typing import Any

from masterkey.gui.services import clipboard_service
from masterkey.gui.state import AppState


class GenerateController:
    def __init__(self, state: AppState) -> None:
        self.state = state

    def copy_generated(self, app: Any) -> tuple[bool, str]:
        value = self.state.generated_password
        if not value:
            return False, "No generated password to copy."
        ok = clipboard_service.copy_text(app, value)
        return (True, "Copied to clipboard.") if ok else (False, "Clipboard unavailable.")

    def clear_generated(self, app: Any = None) -> None:
        value = self.state.generated_password
        self.state.generated_password = None
        if value and app is not None:
            clipboard_service.clear_if_matches(app, value)
