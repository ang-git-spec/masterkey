"""Clipboard service (best-effort, local-only)."""

from __future__ import annotations

from typing import Any


def copy_text(app: Any, text: str) -> bool:
    """Copy ``text`` to the clipboard.

    Parameters:
        app: Qt application providing the clipboard, or ``None``.
        text: Text to copy.

    Returns:
        ``True`` when copied, ``False`` when no clipboard is available.
    """
    try:
        clipboard = app.clipboard() if app is not None else None
        if clipboard is None:
            return False
        clipboard.setText(text)
        return True
    except Exception:
        return False


def clear_if_matches(app: Any, expected: str) -> None:
    """Clear the clipboard only when it still contains ``expected``.

    Parameters:
        app: Qt application providing the clipboard, or ``None``.
        expected: The text that must still be present before clearing.
    """
    try:
        clipboard = app.clipboard() if app is not None else None
        if clipboard is None:
            return
        if clipboard.text() == expected:
            clipboard.clear()
    except Exception:
        return
