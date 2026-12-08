"""Sensitive-state clearing helpers (best effort, no secret persistence)."""

from __future__ import annotations

import contextlib
from typing import Any


def clear_line_edit(widget: Any) -> None:
    """Clear a Qt line-edit-like widget if present."""
    if widget is None:
        return
    clear = getattr(widget, "clear", None)
    if callable(clear):
        # Best effort: a widget that cannot be cleared must not break locking.
        with contextlib.suppress(Exception):
            clear()
    set_text = getattr(widget, "setText", None)
    if callable(set_text):
        # Best effort: a widget that cannot be cleared must not break locking.
        with contextlib.suppress(Exception):
            set_text("")


def clear_sensitive_ui(*widgets: Any) -> None:
    """Clear every supplied widget, ignoring widgets that cannot be cleared."""
    for widget in widgets:
        clear_line_edit(widget)


def clear_clipboard_if_matches(app: Any, expected: str | None) -> None:
    """Clear clipboard only when it still contains the expected value."""
    if not expected:
        return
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
        # Clipboard is best-effort; never raise.
        return
