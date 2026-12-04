"""Non-secret formatting and error-mapping helpers for the GUI."""

from __future__ import annotations

from datetime import datetime, timezone

from masterkey.errors import MasterKeyError


def format_timestamp(value: str | None) -> str:
    """Return a display-safe timestamp string."""
    if not value:
        return "(unknown)"
    try:
        # Accept RFC3339-like UTC timestamps used by vault content.
        normalized = value.replace("Z", "+00:00")
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    except Exception:
        return str(value)


def safe_error_message(exc: BaseException) -> str:
    """Map exceptions to non-secret user-facing messages."""
    if isinstance(exc, MasterKeyError):
        msg = getattr(exc, "message", None)
        if isinstance(msg, str) and msg.strip():
            return msg
    # Never expose raw exception details; they may contain paths or sensitive context.
    return "An unexpected error occurred. No secrets were written."


def safe_error_code(exc: BaseException) -> str | None:
    if isinstance(exc, MasterKeyError):
        code = getattr(exc, "code", None)
        if isinstance(code, str):
            return code
    return None
