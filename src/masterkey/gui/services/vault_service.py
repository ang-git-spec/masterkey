"""Vault service adapter for the GUI."""

from __future__ import annotations

from masterkey.keyfile.format import Keyfile
from masterkey.secrets import Passphrase
from masterkey.vault.service import VaultSession
from masterkey.vault.storage import VaultPaths, ensure_vault_directories


def get_paths() -> VaultPaths:
    """Resolve vault paths from the environment and create their directories."""
    paths = VaultPaths.from_environment()
    ensure_vault_directories(paths)
    return paths


def create_vault(paths: VaultPaths, keyfile: Keyfile, passphrase: Passphrase) -> VaultSession:
    """Create and return a new unlocked vault session."""
    return VaultSession.create(paths, keyfile, passphrase)


def unlock_vault(
    paths: VaultPaths,
    keyfile: Keyfile,
    passphrase: Passphrase,
    *,
    rollback_confirmed: bool = False,
) -> VaultSession:
    """Unlock and return an existing vault session.

    Parameters:
        paths: Resolved vault storage locations.
        keyfile: The keyfile to authenticate.
        passphrase: The master passphrase.
        rollback_confirmed: Whether a rollback warning was explicitly accepted.

    Returns:
        The unlocked vault session.
    """
    return VaultSession.unlock(paths, keyfile, passphrase, rollback_confirmed=rollback_confirmed)


def lock_vault(session: VaultSession | None) -> None:
    """Lock a session when one is present, ignoring a missing lock method."""
    if session is None:
        return
    lock = getattr(session, "lock", None)
    if callable(lock):
        lock()
