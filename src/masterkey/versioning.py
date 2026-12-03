"""Algorithm and keyfile format version dispatch.

Version 1 is the only supported value for both identifiers in this release. Unsupported
values raise :class:`UnsupportedVersionError`; there is no fallback, clamping, or silent
substitution.
"""

from __future__ import annotations

from dataclasses import dataclass

from masterkey.constants import ALGORITHM_VERSION_V1, KEYFILE_FORMAT_VERSION
from masterkey.errors import (
    CODE_UNSUPPORTED_ALGORITHM,
    CODE_UNSUPPORTED_KEYFILE_VERSION,
    UnsupportedVersionError,
)


def ensure_algorithm_version(value: int) -> int:
    """Validate a generation algorithm version.

    Parameters:
        value: Candidate version.

    Returns:
        ``value`` when it is exactly 1.

    Raises:
        UnsupportedVersionError: For any other value, including booleans and non-integers.
    """
    if not isinstance(value, int) or isinstance(value, bool) or value != ALGORITHM_VERSION_V1:
        raise UnsupportedVersionError(code=CODE_UNSUPPORTED_ALGORITHM)
    return value


def ensure_keyfile_format_version(value: int) -> int:
    """Validate a keyfile format version.

    Parameters:
        value: Candidate version.

    Returns:
        ``value`` when it is exactly 1.

    Raises:
        UnsupportedVersionError: For any other value, including booleans and non-integers.
    """
    if not isinstance(value, int) or isinstance(value, bool) or value != KEYFILE_FORMAT_VERSION:
        raise UnsupportedVersionError(code=CODE_UNSUPPORTED_KEYFILE_VERSION)
    return value


def is_supported_algorithm_version(value: int) -> bool:
    """Return ``True`` only for the supported algorithm version."""
    return isinstance(value, int) and not isinstance(value, bool) and value == ALGORITHM_VERSION_V1


@dataclass(frozen=True)
class AlgorithmVersion:
    """Versioned generation algorithm identifier.

    Attributes:
        value: Exactly 1 for ``pwdgen-v1``.
    """

    value: int = ALGORITHM_VERSION_V1

    def __post_init__(self) -> None:
        """Validate the version value."""
        ensure_algorithm_version(self.value)


@dataclass(frozen=True)
class KeyfileFormatVersion:
    """Versioned keyfile format identifier.

    Attributes:
        value: Exactly 1 for ``MKEYFILE`` v1.
    """

    value: int = KEYFILE_FORMAT_VERSION

    def __post_init__(self) -> None:
        """Validate the format version value."""
        ensure_keyfile_format_version(self.value)
