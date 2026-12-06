"""Local non-secret UI settings adapter (no cloud/network)."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_CLIPBOARD_CLEAR_SECONDS = 30
DEFAULT_LOCK_TIMEOUT_SECONDS = 300
DEFAULT_REVEAL_TIMEOUT_SECONDS = 15


@dataclass(frozen=True)
class UiSettings:
    clipboard_clear_seconds: int = DEFAULT_CLIPBOARD_CLEAR_SECONDS
    lock_timeout_seconds: int = DEFAULT_LOCK_TIMEOUT_SECONDS
    reveal_timeout_seconds: int = DEFAULT_REVEAL_TIMEOUT_SECONDS


def _config_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME")
    root = Path(base) if base else Path.home() / ".config"
    return root / "masterkey" / "ui-settings.json"


def _validate(settings: UiSettings) -> UiSettings:
    c = int(settings.clipboard_clear_seconds)
    l = int(settings.lock_timeout_seconds)
    r = int(settings.reveal_timeout_seconds)
    if not (0 <= c <= 3600):
        raise ValueError("clipboard_clear_seconds must be between 0 and 3600")
    if not (0 <= l <= 86400):
        raise ValueError("lock_timeout_seconds must be between 0 and 86400")
    if not (0 <= r <= 3600):
        raise ValueError("reveal_timeout_seconds must be between 0 and 3600")
    return UiSettings(c, l, r)


def load_settings(path: Path | None = None) -> UiSettings:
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
    target = path or _config_path()
    valid = _validate(settings)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(
        json.dumps(
            {
                "clipboard_clear_seconds": valid.clipboard_clear_seconds,
                "lock_timeout_seconds": valid.lock_timeout_seconds,
                "reveal_timeout_seconds": valid.reveal_timeout_seconds,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    os.replace(tmp, target)
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    return target
