"""Profile/policy service adapter for the GUI."""

from __future__ import annotations

from masterkey.policy.model import PasswordPolicy
from masterkey.policy.validation import validate_policy
from masterkey.vault.content import StoredProfile
from masterkey.vault.service import VaultSession


def list_profiles(session: VaultSession) -> tuple[StoredProfile, ...]:
    """Return the stored profiles of an unlocked session."""
    return session.content.profiles


def add_profile(
    session: VaultSession,
    *,
    service: str,
    account: str,
    policy: PasswordPolicy,
) -> StoredProfile:
    """Validate the policy and add one profile to the session.

    Parameters:
        session: The unlocked vault session.
        service: Service display text.
        account: Account display text.
        policy: Password policy for the profile.

    Returns:
        The newly stored profile.
    """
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
) -> StoredProfile:
    """Validate any new policy and update one profile in the session.

    Parameters:
        session: The unlocked vault session.
        profile_id: Identifier of the profile to update.
        service: New service display text, if changing.
        account: New account display text, if changing.
        policy: New password policy, if changing.
        algorithm_version: New algorithm version, if changing.
        confirmed: Explicit confirmation for derivation-relevant changes.

    Returns:
        The updated stored profile.
    """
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
    """Remove one profile and its history from the session."""
    session.remove_profile(profile_id)
