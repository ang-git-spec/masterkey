"""In-memory password policy value object.

``PasswordPolicy`` stores the semantic fields of ``policy-encode-v1``. It performs no
clamping, defaulting, or silent repair; every rule is enforced by
:func:`masterkey.policy.validation.validate_policy` before encoding or generation.

The ``categories`` and ``minimums`` mapping views are provided for callers that prefer
the data-model shape; the scalar fields remain the canonical storage.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from masterkey.constants import (
    CATEGORY_DIGITS,
    CATEGORY_LOWER,
    CATEGORY_ORDER,
    CATEGORY_SYMBOLS,
    CATEGORY_UPPER,
    POLICY_DEFAULT_LENGTH,
    SYMBOL_SET_ID_V1,
)


@dataclass(frozen=True)
class PasswordPolicy:
    """Password rules for one derivation profile.

    Attributes:
        length: Total output length in characters; 8-128, default 16.
        upper: Enable uppercase letters.
        lower: Enable lowercase letters.
        digits: Enable digits.
        symbols: Enable the v1 symbol set.
        min_upper: Required uppercase count; 0-128.
        min_lower: Required lowercase count; 0-128.
        min_digits: Required digit count; 0-128.
        min_symbols: Required symbol count; 0-128.
        excluded: Excluded single code points; at most 256 distinct values.
        symbol_set_id: Symbol set identifier; exactly 1 in v1.
    """

    length: int = POLICY_DEFAULT_LENGTH
    upper: bool = True
    lower: bool = True
    digits: bool = True
    symbols: bool = True
    min_upper: int = 1
    min_lower: int = 1
    min_digits: int = 1
    min_symbols: int = 1
    excluded: tuple[str, ...] = field(default=())
    symbol_set_id: int = SYMBOL_SET_ID_V1

    def __post_init__(self) -> None:
        """Normalize ``excluded`` to an immutable tuple without validating values."""
        excluded: object = self.excluded
        if isinstance(excluded, (list, set, frozenset)):
            object.__setattr__(self, "excluded", tuple(excluded))

    @property
    def categories(self) -> Mapping[str, bool]:
        """Return the four category flags keyed by ``upper``/``lower``/``digits``/``symbols``."""
        return MappingProxyType(
            {
                CATEGORY_UPPER: self.upper,
                CATEGORY_LOWER: self.lower,
                CATEGORY_DIGITS: self.digits,
                CATEGORY_SYMBOLS: self.symbols,
            }
        )

    @property
    def minimums(self) -> Mapping[str, int]:
        """Return the four category minimums keyed by category name."""
        return MappingProxyType(
            {
                CATEGORY_UPPER: self.min_upper,
                CATEGORY_LOWER: self.min_lower,
                CATEGORY_DIGITS: self.min_digits,
                CATEGORY_SYMBOLS: self.min_symbols,
            }
        )

    @property
    def enabled_categories(self) -> tuple[str, ...]:
        """Return enabled category names in the fixed ``upper, lower, digits, symbols`` order."""
        flags = self.categories
        return tuple(name for name in CATEGORY_ORDER if flags[name])

    @property
    def category_flag_bits(self) -> int:
        """Return the ``policy-encode-v1`` category flag byte."""
        bits = 0
        if self.upper:
            bits |= 0b0001
        if self.lower:
            bits |= 0b0010
        if self.digits:
            bits |= 0b0100
        if self.symbols:
            bits |= 0b1000
        return bits

    @classmethod
    def default(cls) -> PasswordPolicy:
        """Return the documented default policy.

        Returns:
            A policy with length 16, all four categories enabled, a minimum of one per
            category, no exclusions, and ``symbol_set_id`` 1.
        """
        return cls()
