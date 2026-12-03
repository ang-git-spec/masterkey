"""Internal generation request and context encoding (``pwdgen-v1``).

A :class:`GenerationRequest` is constructed only after keyfile integrity, passphrase
verification, and version support have passed. It is internal and MUST NOT be exported
from the public ``masterkey`` package.

The context message is::

    LP(service_canonical) || LP(account_canonical) || LP(policy_canonical)
        || u16be(algorithm_version)

where ``LP(x) = u32be(len(x)) || x``.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from masterkey.constants import (
    ALGORITHM_VERSION_V1,
    IDENTIFIER_MAX_CANONICAL_BYTES,
    KEY_MATERIAL_SIZE,
    POLICY_MAX_CANONICAL_BYTES,
    POLICY_MIN_CANONICAL_BYTES,
)
from masterkey.errors import UnsupportedVersionError


def _length_prefix(value: bytes) -> bytes:
    """Return ``u32be(len(value)) || value``."""
    return struct.pack(">I", len(value)) + value


@dataclass(frozen=True)
class GenerationRequest:
    """Transient, internal input to the deterministic generator.

    Attributes:
        k_gen: 32-byte ``K_gen`` subkey.
        algorithm_version: Exactly 1 for ``pwdgen-v1``.
        service_canonical: Canonical service bytes, 1-4096 bytes.
        account_canonical: Canonical account bytes, 1-4096 bytes.
        policy_canonical: Canonical policy bytes, 9-1033 bytes.
    """

    k_gen: bytes
    algorithm_version: int
    service_canonical: bytes
    account_canonical: bytes
    policy_canonical: bytes

    def __post_init__(self) -> None:
        """Validate every field against the data-model constraints."""
        if not isinstance(self.k_gen, bytes) or len(self.k_gen) != KEY_MATERIAL_SIZE:
            raise ValueError("k_gen must be exactly 32 bytes")
        if (
            not isinstance(self.algorithm_version, int)
            or isinstance(self.algorithm_version, bool)
            or self.algorithm_version != ALGORITHM_VERSION_V1
        ):
            raise UnsupportedVersionError()
        for name, value in (
            ("service_canonical", self.service_canonical),
            ("account_canonical", self.account_canonical),
        ):
            if not isinstance(value, bytes) or not (
                1 <= len(value) <= IDENTIFIER_MAX_CANONICAL_BYTES
            ):
                raise ValueError(f"{name} must be 1-4096 bytes")
        if not isinstance(self.policy_canonical, bytes) or not (
            POLICY_MIN_CANONICAL_BYTES <= len(self.policy_canonical) <= POLICY_MAX_CANONICAL_BYTES
        ):
            raise ValueError("policy_canonical must be 9-1033 bytes")

    def __repr__(self) -> str:
        """Return a redacted representation without key material."""
        return (
            "GenerationRequest(k_gen=<redacted>, "
            f"algorithm_version={self.algorithm_version}, "
            f"service_canonical={len(self.service_canonical)} bytes, "
            f"account_canonical={len(self.account_canonical)} bytes, "
            f"policy_canonical={len(self.policy_canonical)} bytes)"
        )


def encode_context(request: GenerationRequest) -> bytes:
    """Encode the byte-exact generation context for ``request``.

    Parameters:
        request: Validated generation request.

    Returns:
        ``LP(service) || LP(account) || LP(policy) || u16be(algorithm_version)``.
    """
    return (
        _length_prefix(request.service_canonical)
        + _length_prefix(request.account_canonical)
        + _length_prefix(request.policy_canonical)
        + struct.pack(">H", request.algorithm_version)
    )
