"""Password policy validation with the documented, ordered rejection rules.

Validation never clamps, defaults, or silently repairs a policy. The first violation in
the documented order raises :class:`PolicyError` with a stable code and a fixed,
actionable, non-secret message.
"""

from __future__ import annotations

from masterkey.constants import (
    CATEGORY_ORDER,
    CATEGORY_SETS,
    POLICY_MAX_EXCLUSIONS,
    POLICY_MAX_LENGTH,
    POLICY_MIN_LENGTH,
    SYMBOL_SET_ID_V1,
)
from masterkey.errors import (
    CODE_POLICY_DISABLED_MIN,
    CODE_POLICY_EMPTY_CATEGORY,
    CODE_POLICY_INVALID_CODEPOINT,
    CODE_POLICY_LENGTH,
    CODE_POLICY_MIN_AVAILABLE,
    CODE_POLICY_MIN_NEGATIVE,
    CODE_POLICY_MIN_RANGE,
    CODE_POLICY_MIN_SUM,
    CODE_POLICY_NO_CATEGORY,
    CODE_POLICY_SYMBOL_SET,
    CODE_POLICY_TOO_MANY_EXCLUSIONS,
    CODE_POLICY_TYPE,
    PolicyError,
)
from masterkey.policy.model import PasswordPolicy

_MAX_MINIMUM = 128


def _is_int(value: object) -> bool:
    """Return ``True`` for real integers, excluding booleans."""
    return isinstance(value, int) and not isinstance(value, bool)


def _is_valid_codepoint(char: object) -> bool:
    """Return ``True`` for a single non-surrogate, non-control Unicode scalar value."""
    if not isinstance(char, str) or len(char) != 1:
        return False
    codepoint = ord(char)
    if 0xD800 <= codepoint <= 0xDFFF:
        return False
    return not (codepoint <= 0x1F or codepoint == 0x7F or 0x80 <= codepoint <= 0x9F)


def effective_exclusions(policy: PasswordPolicy) -> tuple[int, ...]:
    """Return sorted, unique excluded code points that can affect output.

    Exclusions outside every enabled category cannot affect the password and are
    therefore dropped from the canonical encoding.

    Parameters:
        policy: Policy to inspect.

    Returns:
        Ascending unique code points that belong to at least one enabled category set.
    """
    enabled_chars: set[str] = set()
    for name in policy.enabled_categories:
        enabled_chars.update(CATEGORY_SETS[name])
    codepoints = {ord(char) for char in policy.excluded if char in enabled_chars}
    return tuple(sorted(codepoints))


def allowed_set(policy: PasswordPolicy, category: str) -> tuple[str, ...]:
    """Return the sorted allowed characters for one category after exclusions.

    Parameters:
        policy: Policy to inspect.
        category: One of ``upper``, ``lower``, ``digits``, or ``symbols``.

    Returns:
        The category's characters minus effective exclusions, sorted by code point.

    Raises:
        KeyError: If ``category`` is not a known category name.
    """
    excluded = {chr(codepoint) for codepoint in effective_exclusions(policy)}
    return tuple(sorted(set(CATEGORY_SETS[category]) - excluded))


def union_allowed_set(policy: PasswordPolicy) -> tuple[str, ...]:
    """Return the sorted union of allowed characters for all enabled categories.

    Parameters:
        policy: Policy to inspect.

    Returns:
        The deduplicated, code-point-sorted union of enabled allowed sets.
    """
    characters: set[str] = set()
    for name in policy.enabled_categories:
        characters.update(allowed_set(policy, name))
    return tuple(sorted(characters))


def validate_policy(policy: PasswordPolicy) -> None:
    """Validate a password policy in the documented rejection order.

    Parameters:
        policy: Policy to validate.

    Returns:
        ``None`` when the policy is valid.

    Raises:
        PolicyError: On the first violation, with a stable code and a fixed message.
            The offending values are never included in the message.
    """
    if not isinstance(policy, PasswordPolicy):
        raise PolicyError(CODE_POLICY_TYPE)

    if not _is_int(policy.length) or not (POLICY_MIN_LENGTH <= policy.length <= POLICY_MAX_LENGTH):
        raise PolicyError(CODE_POLICY_LENGTH)

    if policy.symbol_set_id != SYMBOL_SET_ID_V1:
        raise PolicyError(CODE_POLICY_SYMBOL_SET)

    flags = policy.categories
    for name in CATEGORY_ORDER:
        if not isinstance(flags[name], bool):
            raise PolicyError(CODE_POLICY_TYPE)
    if not policy.enabled_categories:
        raise PolicyError(CODE_POLICY_NO_CATEGORY)

    minimums = policy.minimums
    for name in CATEGORY_ORDER:
        value = minimums[name]
        if not _is_int(value) or value < 0:
            raise PolicyError(CODE_POLICY_MIN_NEGATIVE)
        if value > _MAX_MINIMUM:
            raise PolicyError(CODE_POLICY_MIN_RANGE)
    for name in CATEGORY_ORDER:
        if not flags[name] and minimums[name] != 0:
            raise PolicyError(CODE_POLICY_DISABLED_MIN)
    if sum(minimums[name] for name in CATEGORY_ORDER) > policy.length:
        raise PolicyError(CODE_POLICY_MIN_SUM)

    if not isinstance(policy.excluded, tuple):
        raise PolicyError(CODE_POLICY_INVALID_CODEPOINT)
    for char in policy.excluded:
        if not _is_valid_codepoint(char):
            raise PolicyError(CODE_POLICY_INVALID_CODEPOINT)
    if len(set(policy.excluded)) > POLICY_MAX_EXCLUSIONS:
        raise PolicyError(CODE_POLICY_TOO_MANY_EXCLUSIONS)

    for name in policy.enabled_categories:
        available = allowed_set(policy, name)
        if not available:
            raise PolicyError(CODE_POLICY_EMPTY_CATEGORY)
    for name in policy.enabled_categories:
        if minimums[name] > len(allowed_set(policy, name)):
            raise PolicyError(CODE_POLICY_MIN_AVAILABLE)

    if not union_allowed_set(policy):
        raise PolicyError(CODE_POLICY_EMPTY_CATEGORY)
