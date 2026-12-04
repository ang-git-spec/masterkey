"""Profile/policy service adapter for the GUI."""

from __future__ import annotations

from typing import Any

from masterkey.policy.model import PasswordPolicy
from masterkey.policy.validation import validate_policy
from masterkey.vault.service import VaultSession


def list_profiles(session: VaultSession) -> tuple[Any, ...]:
    return session.content.profiles


def add_profile(
    session: VaultSession,
    *,
    service: str,
    account: str,
    policy: PasswordPolicy,
) -> Any:
    validate_policy(policy)
    return session.add_profile(service=service, account=account, policy=policy)


def update_profile(
    session: VaultSession,
    profile_id: str,
    *,
    service: str | None = None,
    account: str | None = None,
    policy: PasswordPolicy | None = None,
    algorithm_version: int | None = None,
    confirmed: bool = False,
) -> Any:
    if policy is not None:
        validate_policy(policy)
    return session.update_profile(
        profile_id,
        service=service,
        account=account,
        policy=policy,
        algorithm_version=algorithm_version,
        confirmed=confirmed,
    )


def remove_profile(session: VaultSession, profile_id: str) -> None:
    session.remove_profile(profile_id)
