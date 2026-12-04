"""Synthetic Feature 002 test fixtures.

No value here is a real credential. Keyfiles use deterministic fake material and are
only structurally valid unless a test explicitly verifies their tags with Feature 001.
"""

from __future__ import annotations

from masterkey.keyfile.format import Keyfile
from masterkey.policy.model import PasswordPolicy
from masterkey.vault.content import (
    PolicyRecord,
    Preferences,
    StoredProfile,
    VaultContent,
)


def synthetic_keyfile(*, salt_byte: int = 0x11, material_byte: int = 0x22) -> Keyfile:
    """Return a structurally valid synthetic keyfile with redacted fake material."""
    return Keyfile(
        salt=bytes([salt_byte]) * 16,
        key_material=bytes([material_byte]) * 32,
        verification_tag=bytes([0x33]) * 32,
        integrity_tag=bytes([0x44]) * 32,
    )


def synthetic_policy() -> PasswordPolicy:
    """Return the synthetic default policy used by vault tests."""
    return PasswordPolicy()


def synthetic_policy_record() -> PolicyRecord:
    """Return a synthetic persisted policy record."""
    return PolicyRecord.from_policy(synthetic_policy())


def synthetic_profile(
    *,
    profile_id: str = "6f1c2a9e-3b4d-4c8a-9e2f-1a2b3c4d5e6f",
    service: str = "Example Mail",
    account: str = "alice@example.invalid",
    profile_version: int = 1,
    created_at: str = "2026-12-01T09:10:00Z",
    updated_at: str = "2026-12-01T09:10:00Z",
) -> StoredProfile:
    """Return a synthetic stored profile with empty history."""
    return StoredProfile(
        profile_id=profile_id,
        service=service,
        account=account,
        policy=synthetic_policy_record(),
        algorithm_version=1,
        profile_version=profile_version,
        created_at=created_at,
        updated_at=updated_at,
        history=(),
    )


def synthetic_content(
    *,
    generation: int = 1,
    backup_counter: int = 0,
    profiles: tuple[StoredProfile, ...] = (),
    created_at: str = "2026-12-01T09:00:00Z",
    updated_at: str = "2026-12-01T09:00:00Z",
) -> VaultContent:
    """Return synthetic vault content."""
    return VaultContent(
        content_version=1,
        vault_id="00112233445566778899aabbccddeeff",
        generation=generation,
        backup_counter=backup_counter,
        created_at=created_at,
        updated_at=updated_at,
        profiles=profiles,
        preferences=Preferences(),
    )
