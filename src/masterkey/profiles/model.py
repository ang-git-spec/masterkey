"""In-memory service profile value object.

A profile is the derivation context for one service and account. Persistence, history,
and CRUD screens belong to the later vault feature and are out of scope here. Display
text is stored unchanged; canonicalization happens at generation time so stored profiles
remain readable if display formatting changes.
"""

from __future__ import annotations

from dataclasses import dataclass

from masterkey.constants import (
    ACCOUNT_MAX_CODEPOINTS,
    ALGORITHM_VERSION_V1,
    SERVICE_MAX_CODEPOINTS,
)
from masterkey.errors import CODE_ID_CONTROL, CODE_ID_EMPTY, CODE_ID_TOO_LONG, IdentifierError
from masterkey.identity.canonicalize import contains_control_character, trim_white_space
from masterkey.policy.model import PasswordPolicy
from masterkey.policy.validation import validate_policy
from masterkey.versioning import ensure_algorithm_version


def _validate_display_identifier(value: object, max_codepoints: int) -> None:
    """Validate a raw service or account display string."""
    if not isinstance(value, str):
        raise TypeError("identifier must be str")
    trimmed = trim_white_space(value)
    if not trimmed:
        raise IdentifierError(CODE_ID_EMPTY)
    if contains_control_character(trimmed):
        raise IdentifierError(CODE_ID_CONTROL)
    if len(trimmed) > max_codepoints:
        raise IdentifierError(CODE_ID_TOO_LONG)


@dataclass(frozen=True)
class ServiceProfile:
    """Derivation context for one service and account.

    Attributes:
        service: Service display text; 1-256 code points after trimming.
        account: Account display text; 1-320 code points after trimming.
        policy: Valid :class:`PasswordPolicy`.
        algorithm_version: Exactly 1 for ``pwdgen-v1``.
        profile_version: Monotonic revision; starts at 1 and increments by exactly 1 on
            a derivation-relevant change.
    """

    service: str
    account: str
    policy: PasswordPolicy
    algorithm_version: int = ALGORITHM_VERSION_V1
    profile_version: int = 1

    def __post_init__(self) -> None:
        """Validate identifiers, policy, and version fields.

        Raises:
            IdentifierError: If an identifier is empty, too long, or contains a control
                character.
            PolicyError: If the policy is invalid.
            UnsupportedVersionError: If the algorithm version is unsupported.
            ValueError: If ``profile_version`` is not a positive integer.
        """
        _validate_display_identifier(self.service, SERVICE_MAX_CODEPOINTS)
        _validate_display_identifier(self.account, ACCOUNT_MAX_CODEPOINTS)
        if not isinstance(self.policy, PasswordPolicy):
            raise TypeError("policy must be a PasswordPolicy")
        validate_policy(self.policy)
        ensure_algorithm_version(self.algorithm_version)
        if (
            not isinstance(self.profile_version, int)
            or isinstance(self.profile_version, bool)
            or self.profile_version < 1
        ):
            raise ValueError("profile_version must be a positive integer")
