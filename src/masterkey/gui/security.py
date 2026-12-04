"""Sensitive-state clearing helpers (best effort, no secret persistence)."""

from __future__ import annotations

from typing import Any


def clear_line_edit(widget: Any) -> None:
    """Clear a Qt line-edit-like widget if present."""
    if widget is None:
        return
    clear = getattr(widget, "clear", None)
    if callable(clear):
        try:
            clear()
        except Exception:
            pass
    set_text = getattr(widget, "setText", None)
    if callable(set_text):
        try:
            set_text("")
        except Exception:
            pass


def clear_sensitive_ui(*widgets: Any) -> None:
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
            clipboard.clear()
    except Exception:
        # Clipboard is best-effort; never raise.
        return
