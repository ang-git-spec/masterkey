"""Clipboard service (best-effort, local-only)."""

from __future__ import annotations

from typing import Any


def copy_text(app: Any, text: str) -> bool:
    try:
        clipboard = app.clipboard() if app is not None else None
        if clipboard is None:
            return False
        clipboard.setText(text)
        return True
    except Exception:
        return False


def clear_if_matches(app: Any, expected: str) -> None:
    try:
        clipboard = app.clipboard() if app is not None else None
        if clipboard is None:
            return
        if clipboard.text() == expected:
            clipboard.clear()
    except Exception:
        return
