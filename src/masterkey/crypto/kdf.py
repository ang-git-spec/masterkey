"""Argon2id passphrase key derivation (``argon2id-v1``).

Wraps ``argon2-cffi``'s low-level ``hash_secret_raw`` with the approved parameters and
validates stored keyfile parameters before derivation. Argon2 is never implemented here;
the reviewed library is the only primitive provider.

The library import is deferred so that importing the package does not fail when the
optional runtime dependency is absent. Any attempt to derive a key without the library
raises a clear :class:`ImportError`; no fallback algorithm is ever substituted.
"""

from __future__ import annotations

from typing import cast

from masterkey.constants import (
    KDF_MAX_MEMORY_COST,
    KDF_MAX_PARALLELISM,
    KDF_MAX_TIME_COST,
    KDF_MEMORY_COST_GRANULARITY,
    KDF_MIN_MEMORY_COST,
    KDF_MIN_PARALLELISM,
    KDF_MIN_TIME_COST,
    SALT_SIZE,
)
from masterkey.errors import KeyfileFormatError

DERIVED_KEY_LENGTH = 32
ARGON2_VERSION = 19


def _load_argon2() -> tuple[object, object]:
    """Import ``argon2-cffi`` lazily and return the raw-hash callable and type enum."""
    try:
        from argon2.low_level import Type, hash_secret_raw
    except ImportError as exc:  # pragma: no cover - depends on environment
        raise ImportError(
            "argon2-cffi is required for key derivation; install the approved runtime "
            "dependencies before creating or verifying a keyfile"
        ) from exc
    return hash_secret_raw, Type


def validate_kdf_parameters(time_cost: int, memory_cost: int, parallelism: int) -> None:
    """Validate Argon2id parameters against the approved v1 ranges.

    Parameters:
        time_cost: Iteration count; must be an integer in ``[3, 10]``.
        memory_cost: Memory in KiB; must be an integer in ``[65536, 1048576]`` and a
            multiple of 1024.
        parallelism: Lane count; must be an integer in ``[1, 8]``.

    Raises:
        KeyfileFormatError: If any value is out of range. Values are never clamped or
            substituted.
    """
    for name, value in (
        ("time_cost", time_cost),
        ("memory_cost", memory_cost),
        ("parallelism", parallelism),
    ):
        if not isinstance(value, int) or isinstance(value, bool):
            raise KeyfileFormatError()
        if name == "time_cost" and not (KDF_MIN_TIME_COST <= value <= KDF_MAX_TIME_COST):
            raise KeyfileFormatError()
        if name == "memory_cost" and (
            not (KDF_MIN_MEMORY_COST <= value <= KDF_MAX_MEMORY_COST)
            or value % KDF_MEMORY_COST_GRANULARITY != 0
        ):
            raise KeyfileFormatError()
        if name == "parallelism" and not (KDF_MIN_PARALLELISM <= value <= KDF_MAX_PARALLELISM):
            raise KeyfileFormatError()


def derive_k_pw(
    secret: bytes,
    salt: bytes,
    *,
    time_cost: int,
    memory_cost: int,
    parallelism: int,
) -> bytes:
    """Derive the 32-byte ``K_pw`` from passphrase bytes and the keyfile salt.

    Parameters:
        secret: NFC UTF-8 passphrase bytes. Never logged or persisted.
        salt: The 16-byte per-keyfile salt.
        time_cost: Argon2id iteration count.
        memory_cost: Argon2id memory in KiB.
        parallelism: Argon2id lane count.

    Returns:
        The 32-byte Argon2id output.

    Raises:
        KeyfileFormatError: If the parameters or salt are invalid.
        TypeError: If ``secret`` or ``salt`` is not ``bytes``.
        ImportError: If ``argon2-cffi`` is not installed.
    """
    if not isinstance(secret, bytes) or not isinstance(salt, bytes):
        raise TypeError("secret and salt must be bytes")
    if not secret:
        raise ValueError("secret must not be empty")
    if len(salt) != SALT_SIZE:
        raise KeyfileFormatError()
    validate_kdf_parameters(time_cost, memory_cost, parallelism)

    hash_secret_raw, argon2_type = _load_argon2()
    raw = cast("object", hash_secret_raw)
    derived = raw(  # type: ignore[operator]
        secret=secret,
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
        hash_len=DERIVED_KEY_LENGTH,
        type=getattr(argon2_type, "ID"),
        version=ARGON2_VERSION,
    )
    return cast(bytes, derived)
