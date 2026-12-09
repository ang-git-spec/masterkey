"""Local non-secret UI settings adapter (no cloud/network)."""

from __future__ import annotations

import contextlib
import json
import os
from dataclasses import dataclass
from pathlib import Path

from masterkey.vault.storage import atomic_write_file

DEFAULT_CLIPBOARD_CLEAR_SECONDS = 30
DEFAULT_LOCK_TIMEOUT_SECONDS = 300
DEFAULT_REVEAL_TIMEOUT_SECONDS = 15


@dataclass(frozen=True)
class UiSettings:
    """Non-secret UI security settings.

    Attributes:
        clipboard_clear_seconds: Seconds before the clipboard is cleared.
        lock_timeout_seconds: Idle seconds before the vault locks.
        reveal_timeout_seconds: Seconds a revealed secret stays visible.
    """

    clipboard_clear_seconds: int = DEFAULT_CLIPBOARD_CLEAR_SECONDS
    lock_timeout_seconds: int = DEFAULT_LOCK_TIMEOUT_SECONDS
    reveal_timeout_seconds: int = DEFAULT_REVEAL_TIMEOUT_SECONDS


def _config_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME")
    root = Path(base) if base else Path.home() / ".config"
    return root / "masterkey" / "ui-settings.json"


def _validate(settings: UiSettings) -> UiSettings:
    clipboard = int(settings.clipboard_clear_seconds)
    lock = int(settings.lock_timeout_seconds)
    reveal = int(settings.reveal_timeout_seconds)
    if not (0 <= clipboard <= 3600):
        raise ValueError("clipboard_clear_seconds must be between 0 and 3600")
    if not (0 <= lock <= 86400):
        raise ValueError("lock_timeout_seconds must be between 0 and 86400")
    if not (0 <= reveal <= 3600):
        raise ValueError("reveal_timeout_seconds must be between 0 and 3600")
    return UiSettings(clipboard, lock, reveal)


def load_settings(path: Path | None = None) -> UiSettings:
    """Load UI settings, falling back to defaults on any read or parse failure.

    Parameters:
        path: Optional settings path; defaults to the XDG configuration location.

    Returns:
        The validated settings, or defaults when nothing valid is stored.
    """
    target = path or _config_path()
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return UiSettings()
    except Exception:
        return UiSettings()
    if not isinstance(data, dict):
        return UiSettings()
    try:
        return _validate(
            UiSettings(
                clipboard_clear_seconds=int(
                    data.get("clipboard_clear_seconds", DEFAULT_CLIPBOARD_CLEAR_SECONDS)
                ),
                lock_timeout_seconds=int(
                    data.get("lock_timeout_seconds", DEFAULT_LOCK_TIMEOUT_SECONDS)
                ),
                reveal_timeout_seconds=int(
                    data.get("reveal_timeout_seconds", DEFAULT_REVEAL_TIMEOUT_SECONDS)
                ),
            )
        )
    except Exception:
        return UiSettings()


def save_settings(settings: UiSettings, path: Path | None = None) -> Path:
    """Validate and atomically persist UI settings with mode ``0600``.

    Parameters:
        settings: Settings to save.
        path: Optional settings path; defaults to the XDG configuration location.

    Returns:
        The path that was written.

    Raises:
        ValueError: If a setting is out of its supported range.
    """
    target = path or _config_path()
    valid = _validate(settings)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = (
        json.dumps(
            {
                "clipboard_clear_seconds": valid.clipboard_clear_seconds,
                "lock_timeout_seconds": valid.lock_timeout_seconds,
                "reveal_timeout_seconds": valid.reveal_timeout_seconds,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    ).encode("utf-8")
    atomic_write_file(target, payload)
    # Best effort: settings are non-secret, but mode 0600 is still preferred.
    with contextlib.suppress(OSError):
        os.chmod(target, 0o600)
    return target
