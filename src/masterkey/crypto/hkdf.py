"""HKDF-SHA-256 key derivation with per-context salts.

Implements ``hkdf-sha256-v1`` from the cryptographic architecture. Each subkey uses a
unique salt derived from the keyfile salt and a distinct, versioned label:

``salt_ctx(label) = SHA-256("MasterKey/v1/hkdf-salt" || keyfile_salt || label)``

The same label is used as the HKDF ``info`` input. Subkeys are independent and MUST NOT
be reused for another purpose.
"""

from __future__ import annotations

import hashlib
from typing import Final

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from masterkey.constants import LABEL_HKDF_SALT_PREFIX, SALT_SIZE

DEFAULT_SUBKEY_LENGTH: Final[int] = 32


def _as_label_bytes(label: bytes | str) -> bytes:
    """Return ``label`` as ASCII bytes, rejecting non-ASCII labels."""
    if isinstance(label, str):
        try:
            return label.encode("ascii")
        except UnicodeEncodeError as exc:  # pragma: no cover - programmer error
            raise ValueError("HKDF labels must be ASCII") from exc
    if not isinstance(label, bytes):
        raise TypeError("label must be bytes or str")
    if not label:
        raise ValueError("HKDF labels must not be empty")
    label.decode("ascii")
    return label


def salt_ctx(keyfile_salt: bytes, label: bytes | str) -> bytes:
    """Compute the per-context HKDF salt for ``label``.

    Parameters:
        keyfile_salt: The 16-byte per-keyfile salt stored in the keyfile.
        label: ASCII domain-separation label for the subkey context.

    Returns:
        The 32-byte SHA-256 digest of the salt prefix, keyfile salt, and label.

    Raises:
        ValueError: If ``keyfile_salt`` is not exactly 16 bytes or ``label`` is empty
            or not ASCII.
        TypeError: If an argument has the wrong type.
    """
    if not isinstance(keyfile_salt, bytes):
        raise TypeError("keyfile_salt must be bytes")
    if len(keyfile_salt) != SALT_SIZE:
        raise ValueError("keyfile_salt must be exactly 16 bytes")
    label_bytes = _as_label_bytes(label)
    return hashlib.sha256(LABEL_HKDF_SALT_PREFIX + keyfile_salt + label_bytes).digest()


def derive_subkey(
    ikm: bytes,
    keyfile_salt: bytes,
    label: bytes | str,
    length: int = DEFAULT_SUBKEY_LENGTH,
) -> bytes:
    """Derive one 32-byte subkey with HKDF-SHA-256.

    Parameters:
        ikm: Input keying material (``K_kf`` or ``K_pw || K_kf``).
        keyfile_salt: The 16-byte per-keyfile salt.
        label: ASCII domain-separation label, used as both the ``salt_ctx`` label and
            the HKDF ``info`` input.
        length: Output length in bytes; v1 uses 32.

    Returns:
        The derived subkey bytes.

    Raises:
        ValueError: If inputs are empty or out of range.
        TypeError: If an argument has the wrong type.
    """
    if not isinstance(ikm, bytes):
        raise TypeError("ikm must be bytes")
    if not ikm:
        raise ValueError("ikm must not be empty")
    if not isinstance(length, int) or isinstance(length, bool) or length <= 0:
        raise ValueError("length must be a positive integer")
    label_bytes = _as_label_bytes(label)
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt_ctx(keyfile_salt, label_bytes),
        info=label_bytes,
    )
    return hkdf.derive(ikm)
