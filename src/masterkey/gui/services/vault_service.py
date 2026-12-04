"""Vault service adapter for the GUI."""

from __future__ import annotations

from pathlib import Path

from masterkey.keyfile.format import Keyfile
from masterkey.secrets import Passphrase
from masterkey.vault.service import VaultSession
from masterkey.vault.storage import VaultPaths, ensure_vault_directories


def get_paths() -> VaultPaths:
    paths = VaultPaths.from_environment()
    ensure_vault_directories(paths)
    return paths


def create_vault(paths: VaultPaths, keyfile: Keyfile, passphrase: Passphrase) -> VaultSession:
    return VaultSession.create(paths, keyfile, passphrase)


def unlock_vault(
    paths: VaultPaths,
    keyfile: Keyfile,
    passphrase: Passphrase,
    *,
    rollback_confirmed: bool = False,
) -> VaultSession:
    return VaultSession.unlock(paths, keyfile, passphrase, rollback_confirmed=rollback_confirmed)


def lock_vault(session: VaultSession | None) -> None:
    if session is None:
        return
    lock = getattr(session, "lock", None)
    if callable(lock):
        lock()
