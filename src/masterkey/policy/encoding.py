"""Canonical password-policy encoding (``policy-encode-v1``).

The canonical form is a 9-byte header followed by zero or more 4-byte excluded code
points::

    u8 length
    u8 category_flags
    u8 min_upper
    u8 min_lower
    u8 min_digits
    u8 min_symbols
    u8 symbol_set_id
    u16be exclusion_count
    u32be excluded_codepoint[...]

Only this encoding is used in the generation context. Display order, duplicate
exclusions, and exclusions outside enabled categories never affect it.
"""

from __future__ import annotations

import struct

from masterkey.constants import (
    POLICY_MAX_CANONICAL_BYTES,
    POLICY_MAX_EXCLUSIONS,
    POLICY_MIN_CANONICAL_BYTES,
)
from masterkey.errors import CODE_POLICY_TYPE, PolicyError
from masterkey.policy.model import PasswordPolicy
from masterkey.policy.validation import effective_exclusions, validate_policy

_HEADER = struct.Struct(">BBBBBBBH")


def encode_policy(policy: PasswordPolicy) -> bytes:
    """Validate and encode a policy as canonical ``policy-encode-v1`` bytes.

    Parameters:
        policy: Policy to encode.

    Returns:
        Between 9 and 1033 bytes of canonical encoding.

    Raises:
        PolicyError: If the policy is invalid. No partial or repaired encoding is
            returned.
    """
    validate_policy(policy)
    exclusions = effective_exclusions(policy)
    encoded = bytearray(
        _HEADER.pack(
            policy.length,
            policy.category_flag_bits,
            policy.min_upper,
            policy.min_lower,
            policy.min_digits,
            policy.min_symbols,
            policy.symbol_set_id,
            len(exclusions),
        )
    )
    for codepoint in exclusions:
        encoded += struct.pack(">I", codepoint)
    return bytes(encoded)


def decode_policy(data: bytes) -> PasswordPolicy:
    """Decode canonical ``policy-encode-v1`` bytes into a policy value object.

    The generator receives canonical policy bytes rather than a policy object, so this
    function reconstructs the exact semantic fields used for slot construction.

    Parameters:
        data: Canonical policy bytes.

    Returns:
        The decoded policy. Exclusions are the effective exclusions present in the
        canonical encoding.

    Raises:
        PolicyError: If the encoding is structurally invalid or describes an invalid
            policy.
        TypeError: If ``data`` is not ``bytes``.
    """
    if not isinstance(data, bytes):
        raise TypeError("policy encoding must be bytes")
    if not (POLICY_MIN_CANONICAL_BYTES <= len(data) <= POLICY_MAX_CANONICAL_BYTES):
        raise PolicyError(CODE_POLICY_TYPE)
    if (len(data) - POLICY_MIN_CANONICAL_BYTES) % 4 != 0:
        raise PolicyError(CODE_POLICY_TYPE)

    (
        length,
        flags,
        min_upper,
        min_lower,
        min_digits,
        min_symbols,
        symbol_set_id,
        exclusion_count,
    ) = _HEADER.unpack_from(data, 0)

    if flags & 0b11110000:
        raise PolicyError(CODE_POLICY_TYPE)
    if exclusion_count > POLICY_MAX_EXCLUSIONS:
        raise PolicyError(CODE_POLICY_TYPE)
    if len(data) != POLICY_MIN_CANONICAL_BYTES + 4 * exclusion_count:
        raise PolicyError(CODE_POLICY_TYPE)

    codepoints: list[int] = []
    for index in range(exclusion_count):
        (codepoint,) = struct.unpack_from(">I", data, POLICY_MIN_CANONICAL_BYTES + 4 * index)
        if codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
            raise PolicyError(CODE_POLICY_TYPE)
        if codepoints and codepoint <= codepoints[-1]:
            raise PolicyError(CODE_POLICY_TYPE)
        codepoints.append(codepoint)

    policy = PasswordPolicy(
        length=length,
        upper=bool(flags & 0b0001),
        lower=bool(flags & 0b0010),
        digits=bool(flags & 0b0100),
        symbols=bool(flags & 0b1000),
        min_upper=min_upper,
        min_lower=min_lower,
        min_digits=min_digits,
        min_symbols=min_symbols,
        excluded=tuple(chr(codepoint) for codepoint in codepoints),
        symbol_set_id=symbol_set_id,
    )
    validate_policy(policy)
    return policy
