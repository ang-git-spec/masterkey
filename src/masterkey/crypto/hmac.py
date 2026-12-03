"""HMAC-SHA-256 helpers and constant-time tag comparison.

Uses only the Python standard library. Tags are always compared with
:func:`hmac.compare_digest`; direct ``==`` comparison of authentication tags is
prohibited by the cryptographic architecture.
"""

from __future__ import annotations

import hmac as _hmac
from hashlib import sha256


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """Return the 32-byte HMAC-SHA-256 tag of ``message`` under ``key``.

    Parameters:
        key: HMAC key bytes. The key is secret material and MUST NOT be logged.
        message: Message bytes to authenticate.

    Returns:
        The 32-byte authentication tag.

    Raises:
        TypeError: If an argument is not ``bytes``.
    """
    if not isinstance(key, bytes) or not isinstance(message, bytes):
        raise TypeError("key and message must be bytes")
    return _hmac.new(key, message, sha256).digest()


def constant_time_compare(left: bytes, right: bytes) -> bool:
    """Compare two byte strings in constant time.

    Parameters:
        left: First byte string.
        right: Second byte string.

    Returns:
        ``True`` when the values are equal, ``False`` otherwise. Differing lengths
        return ``False`` without short-circuiting on content.
    """
    if not isinstance(left, bytes) or not isinstance(right, bytes):
        raise TypeError("compared values must be bytes")
    return _hmac.compare_digest(left, right)


def verify_tag(key: bytes, message: bytes, expected_tag: bytes) -> bool:
    """Recompute an HMAC-SHA-256 tag and compare it in constant time.

    Parameters:
        key: HMAC key bytes.
        message: Authenticated message bytes.
        expected_tag: Tag value to compare against.

    Returns:
        ``True`` only when the recomputed tag matches ``expected_tag``.
    """
    return constant_time_compare(hmac_sha256(key, message), expected_tag)
