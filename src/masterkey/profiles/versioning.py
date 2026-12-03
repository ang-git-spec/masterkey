"""Derivation-relevant profile change planning and application.

Changes are compared by canonical bytes, not display text. A change that leaves the
canonical service bytes, canonical account bytes, canonical policy bytes, and algorithm
version unchanged is not derivation-relevant and MUST NOT increment ``profile_version``.

A derivation-relevant change requires explicit confirmation and increments
``profile_version`` by exactly 1.
"""

from __future__ import annotations

from dataclasses import dataclass

from masterkey.errors import ConfirmationRequiredError
from masterkey.identity.canonicalize import canonicalize_account, canonicalize_service
from masterkey.policy.encoding import encode_policy
from masterkey.policy.model import PasswordPolicy
from masterkey.profiles.model import ServiceProfile
from masterkey.versioning import ensure_algorithm_version

_REASON_NONE = "no derivation-relevant change"
_REASON_DERIVATION = "derivation-relevant change"


@dataclass(frozen=True)
class ProfileChange:
    """Planned profile change.

    Attributes:
        requires_confirmation: ``True`` for a derivation-relevant change.
        new_profile_version: Resulting ``profile_version``.
        reason: Fixed, non-secret explanation.
        service: Replacement service text, if any.
        account: Replacement account text, if any.
        policy: Replacement policy, if any.
        algorithm_version: Replacement algorithm version, if any.
    """

    requires_confirmation: bool
    new_profile_version: int
    reason: str
    service: str | None = None
    account: str | None = None
    policy: PasswordPolicy | None = None
    algorithm_version: int | None = None


def plan_profile_change(
    profile: ServiceProfile,
    *,
    service: str | None = None,
    account: str | None = None,
    policy: PasswordPolicy | None = None,
    algorithm_version: int | None = None,
) -> ProfileChange:
    """Plan a profile change and detect derivation relevance.

    Parameters:
        profile: Current profile.
        service: New service text, or ``None`` to keep the current value.
        account: New account text, or ``None`` to keep the current value.
        policy: New policy, or ``None`` to keep the current value.
        algorithm_version: New algorithm version, or ``None`` to keep the current value.

    Returns:
        A change whose ``requires_confirmation`` is true only when canonical bytes or the
        algorithm version differ.

    Raises:
        TypeError: If ``profile`` is not a :class:`ServiceProfile`.
        IdentifierError: If a proposed identifier is invalid.
        PolicyError: If a proposed policy is invalid.
        UnsupportedVersionError: If a proposed algorithm version is unsupported.
    """
    if not isinstance(profile, ServiceProfile):
        raise TypeError("profile must be a ServiceProfile")

    new_service = profile.service if service is None else service
    new_account = profile.account if account is None else account
    new_policy = profile.policy if policy is None else policy
    new_version = profile.algorithm_version if algorithm_version is None else algorithm_version

    ensure_algorithm_version(new_version)

    relevant = (
        canonicalize_service(new_service) != canonicalize_service(profile.service)
        or canonicalize_account(new_account) != canonicalize_account(profile.account)
        or encode_policy(new_policy) != encode_policy(profile.policy)
        or new_version != profile.algorithm_version
    )

    return ProfileChange(
        requires_confirmation=relevant,
        new_profile_version=profile.profile_version + 1 if relevant else profile.profile_version,
        reason=_REASON_DERIVATION if relevant else _REASON_NONE,
        service=service,
        account=account,
        policy=policy,
        algorithm_version=algorithm_version,
    )


def apply_profile_change(
    profile: ServiceProfile,
    change: ProfileChange,
    *,
    confirmed: bool,
) -> ServiceProfile:
    """Apply a planned change, enforcing explicit confirmation.

    Parameters:
        profile: Current profile.
        change: Change produced by :func:`plan_profile_change`.
        confirmed: Whether the user explicitly confirmed a derivation-relevant change.

    Returns:
        The updated profile.

    Raises:
        ConfirmationRequiredError: If confirmation is required but not supplied.
        TypeError: If an argument has the wrong type.
    """
    if not isinstance(profile, ServiceProfile):
        raise TypeError("profile must be a ServiceProfile")
    if not isinstance(change, ProfileChange):
        raise TypeError("change must be a ProfileChange")
    if change.requires_confirmation and not confirmed:
        raise ConfirmationRequiredError()

    return ServiceProfile(
        service=profile.service if change.service is None else change.service,
        account=profile.account if change.account is None else change.account,
        policy=profile.policy if change.policy is None else change.policy,
        algorithm_version=(
            profile.algorithm_version
            if change.algorithm_version is None
            else change.algorithm_version
        ),
        profile_version=change.new_profile_version,
    )
