"""Clipboard service (best-effort, local-only)."""

from __future__ import annotations

import contextlib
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
            # Qt on Wayland may treat clear() as a no-op; force empty text as well.
            with contextlib.suppress(Exception):
                clipboard.clear()
            clipboard.setText("")
    except Exception:
        return
