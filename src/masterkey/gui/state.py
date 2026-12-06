"""In-memory GUI session state.

This module holds transient UI state only. It MUST NOT persist secrets or decrypted
vault content to disk, logs, or diagnostics.
"""

from __future__ import annotations

import contextlib
from dataclasses import dataclass, field
from typing import Any

from masterkey.vault.service import VaultSession


@dataclass
class AppState:
    """Mutable application state for one GUI session."""

    vault_session: VaultSession | None = None
    generated_password: str | None = None
    status_message: str = "Locked. Authenticate with passphrase and keyfile."
    selected_profile_id: str | None = None
    # Non-secret UI metadata only.
    vault_path: str | None = None
    last_error_code: str | None = None
    _sensitive_fields: dict[str, Any] = field(default_factory=dict)

    @property
    def is_unlocked(self) -> bool:
        """Return ``True`` when a vault session is held."""
        return self.vault_session is not None

    def set_sensitive_field(self, name: str, value: Any) -> None:
        """Store a transient sensitive UI value in memory only."""
        self._sensitive_fields[name] = value

    def get_sensitive_field(self, name: str, default: Any = None) -> Any:
        """Return a transient sensitive UI value held in memory."""
        return self._sensitive_fields.get(name, default)

    def clear_sensitive(self) -> None:
        """Clear sensitive in-memory state (best effort)."""
        self.generated_password = None
        self.selected_profile_id = None
        self.last_error_code = None
        self._sensitive_fields.clear()
        session = self.vault_session
        self.vault_session = None
        if session is not None:
            lock = getattr(session, "lock", None)
            if callable(lock):
                # Locking must not raise into UI shutdown paths; state is already cleared.
                with contextlib.suppress(Exception):
                    lock()
        self.status_message = "Locked. Authenticate with passphrase and keyfile."
