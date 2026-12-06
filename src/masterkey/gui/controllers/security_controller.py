"""Security settings controller."""

from __future__ import annotations

from masterkey.gui.services.settings_service import UiSettings, load_settings, save_settings


class SecurityController:
    def load(self) -> UiSettings:
        return load_settings()

    def save(
        self, clipboard_clear_seconds: int, lock_timeout_seconds: int, reveal_timeout_seconds: int
    ) -> UiSettings:
        settings = UiSettings(
            clipboard_clear_seconds=int(clipboard_clear_seconds),
            lock_timeout_seconds=int(lock_timeout_seconds),
            reveal_timeout_seconds=int(reveal_timeout_seconds),
        )
        save_settings(settings)
        return settings
