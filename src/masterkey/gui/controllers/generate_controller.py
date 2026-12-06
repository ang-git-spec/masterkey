"""Generate/copy controller."""

from __future__ import annotations

from typing import Any

from masterkey.gui.services import clipboard_service
from masterkey.gui.state import AppState


class GenerateController:
    """Coordinate copying and clearing of the generated password."""

    def __init__(self, state: AppState) -> None:
        """Initialize the controller.

        Parameters:
            state: Shared application state holding the generated password.
        """
        self.state = state

    def copy_generated(self, app: Any) -> tuple[bool, str]:
        """Copy the generated password to the clipboard.

        Parameters:
            app: Qt application used to access the clipboard.

        Returns:
            ``(True, message)`` when copied, otherwise ``(False, message)``.
        """
        value = self.state.generated_password
        if not value:
            return False, "No generated password to copy."
        ok = clipboard_service.copy_text(app, value)
        return (True, "Copied to clipboard.") if ok else (False, "Clipboard unavailable.")

    def clear_generated(self, app: Any = None) -> None:
        """Clear the generated password and, when possible, the matching clipboard text.

        Parameters:
            app: Qt application used to clear the clipboard; omitted when unavailable.
        """
        value = self.state.generated_password
        self.state.generated_password = None
        if value and app is not None:
            clipboard_service.clear_if_matches(app, value)
