"""Approved encrypted-vault public surface.

Internal AAD, AEAD, JSON, storage, and profile-mutation helpers are intentionally not
exported here. The only password-generation entry point remains Feature 001
``masterkey.generate_password``.
"""

from __future__ import annotations

from masterkey.vault.content import (
    HistorySnapshot,
    PolicyRecord,
    Preferences,
    StoredProfile,
    VaultContent,
)
from masterkey.vault.marker import RollbackMarker
from masterkey.vault.migration import MigrationPlan, migrate_vault, plan_migration
from masterkey.vault.service import VaultSession
from masterkey.vault.storage import VaultPaths

__all__ = [
    "HistorySnapshot",
    "MigrationPlan",
    "PolicyRecord",
    "Preferences",
    "RollbackMarker",
    "StoredProfile",
    "VaultContent",
    "VaultPaths",
    "VaultSession",
    "migrate_vault",
    "plan_migration",
]
