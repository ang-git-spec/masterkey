"""Security settings controller."""

from __future__ import annotations

from masterkey.gui.services.settings_service import UiSettings, load_settings, save_settings


class SecurityController:
    """Load and persist UI security settings."""

    def load(self) -> UiSettings:
        """Return the currently persisted UI settings."""
        return load_settings()

    def save(
        self, clipboard_clear_seconds: int, lock_timeout_seconds: int, reveal_timeout_seconds: int
    ) -> UiSettings:
        """Persist UI security settings.

        Parameters:
            clipboard_clear_seconds: Seconds before the clipboard is cleared.
            lock_timeout_seconds: Idle seconds before the vault locks.
            reveal_timeout_seconds: Seconds a revealed secret stays visible.

        Returns:
            The saved settings.
        """
        settings = UiSettings(
            clipboard_clear_seconds=int(clipboard_clear_seconds),
            lock_timeout_seconds=int(lock_timeout_seconds),
            reveal_timeout_seconds=int(reveal_timeout_seconds),
        )
        save_settings(settings)
        return settings
