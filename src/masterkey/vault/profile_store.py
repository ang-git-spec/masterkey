"""Profile CRUD, canonical duplicate detection, and bounded history.

Derivation relevance is decided from Feature 001 canonical service/account bytes, the
canonical policy bytes, and the algorithm version. A derivation-relevant change appends
the prior state to history, increments ``profile_version`` by exactly one, and requires
explicit confirmation.
"""

from __future__ import annotations

import uuid
import warnings
from dataclasses import replace

from masterkey.constants import (
    MAX_PROFILE_HISTORY,
    MAX_PROFILES,
)
from masterkey.errors import ConfirmationRequiredError, VaultContentError
from masterkey.identity.canonicalize import canonicalize_account, canonicalize_service
from masterkey.policy.model import PasswordPolicy
from masterkey.profiles.model import ServiceProfile
from masterkey.profiles.versioning import apply_profile_change, plan_profile_change
from masterkey.vault.content import (
    HistorySnapshot,
    PolicyRecord,
    StoredProfile,
    VaultContent,
    format_timestamp,
)


class DuplicateProfileWarning(UserWarning):
    """Warns that canonical service and account identifiers already exist."""


def stored_profile_to_service(profile: StoredProfile) -> ServiceProfile:
    """Map a stored profile to the Feature 001 generation request value."""
    if not isinstance(profile, StoredProfile):
        raise TypeError("profile must be StoredProfile")
    return ServiceProfile(
        service=profile.service,
        account=profile.account,
        policy=profile.policy.to_policy(),
        algorithm_version=profile.algorithm_version,
        profile_version=profile.profile_version,
    )


def find_duplicate_profiles(
    content: VaultContent,
    service: str,
    account: str,
    *,
    exclude_profile_id: str | None = None,
) -> tuple[str, ...]:
    """Return profile identifiers whose canonical service and account both match."""
    if not isinstance(content, VaultContent):
        raise TypeError("content must be VaultContent")
    service_bytes = canonicalize_service(service)
    account_bytes = canonicalize_account(account)
    duplicates: list[str] = []
    for profile in content.profiles:
        if profile.profile_id == exclude_profile_id:
            continue
        if (
            canonicalize_service(profile.service) == service_bytes
            and canonicalize_account(profile.account) == account_bytes
        ):
            duplicates.append(profile.profile_id)
    return tuple(duplicates)


def warn_if_duplicate(
    content: VaultContent,
    service: str,
    account: str,
    *,
    exclude_profile_id: str | None = None,
) -> tuple[str, ...]:
    """Emit a non-secret warning when canonical identifiers already exist."""
    duplicates = find_duplicate_profiles(
        content,
        service,
        account,
        exclude_profile_id=exclude_profile_id,
    )
    if duplicates:
        warnings.warn(
            "A profile with the same canonical service and account already exists.",
            DuplicateProfileWarning,
            stacklevel=2,
        )
    return duplicates


def add_profile(
    content: VaultContent,
    service: str,
    account: str,
    policy: PasswordPolicy,
    *,
    now: str,
    profile_id: str | None = None,
) -> tuple[VaultContent, StoredProfile]:
    """Add one profile without changing generation or content timestamps."""
    if not isinstance(content, VaultContent):
        raise TypeError("content must be VaultContent")
    if not isinstance(policy, PasswordPolicy):
        raise TypeError("policy must be a PasswordPolicy")
    if len(content.profiles) >= MAX_PROFILES:
        raise VaultContentError()
    selected_id = str(uuid.uuid4()) if profile_id is None else profile_id
    timestamp = format_timestamp() if now is None else now
    profile = StoredProfile(
        profile_id=selected_id,
        service=service,
        account=account,
        policy=PolicyRecord.from_policy(policy),
        algorithm_version=1,
        profile_version=1,
        created_at=timestamp,
        updated_at=timestamp,
        history=(),
    )
    updated = replace(content, profiles=content.profiles + (profile,))
    return updated, profile


def update_profile(
    content: VaultContent,
    profile_id: str,
    *,
    service: str | None,
    account: str | None,
    policy: PasswordPolicy | None,
    algorithm_version: int | None,
    confirmed: bool,
    now: str,
) -> tuple[VaultContent, StoredProfile]:
    """Update one profile and preserve derivation-relevant history."""
    if not isinstance(content, VaultContent):
        raise TypeError("content must be VaultContent")
    existing = next(
        (profile for profile in content.profiles if profile.profile_id == profile_id),
        None,
    )
    if existing is None:
        raise KeyError(profile_id)

    timestamp = format_timestamp() if now is None else now
    current = stored_profile_to_service(existing)
    change = plan_profile_change(
        current,
        service=service,
        account=account,
        policy=policy,
        algorithm_version=algorithm_version,
    )
    if change.requires_confirmation and not confirmed:
        raise ConfirmationRequiredError()
    updated_service = apply_profile_change(current, change, confirmed=confirmed)

    unchanged_display = (
        updated_service.service == existing.service
        and updated_service.account == existing.account
        and PolicyRecord.from_policy(updated_service.policy) == existing.policy
        and updated_service.algorithm_version == existing.algorithm_version
    )
    if unchanged_display and updated_service.profile_version == existing.profile_version:
        return content, existing

    if timestamp < existing.updated_at:
        raise VaultContentError()

    if change.requires_confirmation:
        snapshot = HistorySnapshot(
            profile_version=existing.profile_version,
            service=existing.service,
            account=existing.account,
            policy=existing.policy,
            algorithm_version=existing.algorithm_version,
            updated_at=existing.updated_at,
        )
        history = existing.history + (snapshot,)
        if len(history) > MAX_PROFILE_HISTORY:
            history = history[-MAX_PROFILE_HISTORY:]
    else:
        history = existing.history

    updated_profile = StoredProfile(
        profile_id=existing.profile_id,
        service=updated_service.service,
        account=updated_service.account,
        policy=PolicyRecord.from_policy(updated_service.policy),
        algorithm_version=updated_service.algorithm_version,
        profile_version=updated_service.profile_version,
        created_at=existing.created_at,
        updated_at=timestamp,
        history=history,
    )
    profiles = tuple(
        updated_profile if profile.profile_id == profile_id else profile
        for profile in content.profiles
    )
    return replace(content, profiles=profiles), updated_profile


def remove_profile(content: VaultContent, profile_id: str) -> VaultContent:
    """Remove a profile and all of its history."""
    if not isinstance(content, VaultContent):
        raise TypeError("content must be VaultContent")
    if not any(profile.profile_id == profile_id for profile in content.profiles):
        raise KeyError(profile_id)
    return replace(
        content,
        profiles=tuple(
            profile for profile in content.profiles if profile.profile_id != profile_id
        ),
    )
