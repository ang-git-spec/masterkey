"""Service and account identifier canonicalization (``idnorm-v1``).

The procedure is fixed and order-sensitive:

1. trim leading and trailing Unicode ``White_Space`` characters;
2. apply NFKC;
3. apply full case folding;
4. apply NFC;
5. encode as UTF-8.

The runtime Unicode table version is checked before canonicalization so that a silent
Unicode drift can never change derived passwords. A mismatch raises
:class:`UnsupportedVersionError`.
"""

from __future__ import annotations

import unicodedata

from masterkey.constants import (
    ACCOUNT_MAX_CODEPOINTS,
    IDENTIFIER_MAX_CANONICAL_BYTES,
    SERVICE_MAX_CODEPOINTS,
    UNICODE_VERSION,
    WHITE_SPACE_CODEPOINTS,
)
from masterkey.errors import (
    CODE_ID_CONTROL,
    CODE_ID_EMPTY,
    CODE_ID_TOO_LONG,
    CODE_UNSUPPORTED_UNICODE,
    IdentifierError,
    UnsupportedVersionError,
)


def trim_white_space(text: str) -> str:
    """Trim leading and trailing Unicode ``White_Space`` characters.

    Unlike :meth:`str.strip`, this uses the pinned ``White_Space`` property table, so
    characters such as ``U+001C`` are preserved rather than trimmed.

    Parameters:
        text: Input text.

    Returns:
        ``text`` without leading or trailing ``White_Space`` code points.
    """
    start = 0
    end = len(text)
    while start < end and ord(text[start]) in WHITE_SPACE_CODEPOINTS:
        start += 1
    while end > start and ord(text[end - 1]) in WHITE_SPACE_CODEPOINTS:
        end -= 1
    return text[start:end]


def check_unicode_version() -> None:
    """Verify that the runtime Unicode tables match the approved version.

    Raises:
        UnsupportedVersionError: If ``unicodedata.unidata_version`` differs from
            ``UNICODE_VERSION`` (15.0.0).
    """
    if unicodedata.unidata_version != UNICODE_VERSION:
        raise UnsupportedVersionError(code=CODE_UNSUPPORTED_UNICODE)


def contains_control_character(text: str) -> bool:
    """Return ``True`` when ``text`` contains a C0 or C1 control code point.

    The C0 range is ``U+0000``-``U+001F`` plus ``U+007F`` (DEL); C1 is
    ``U+0080``-``U+009F``.
    """
    for char in text:
        codepoint = ord(char)
        if codepoint <= 0x1F or codepoint == 0x7F or 0x80 <= codepoint <= 0x9F:
            return True
    return False


def _canonicalize(text: str, max_codepoints: int) -> bytes:
    """Apply ``idnorm-v1`` with a code-point limit and return UTF-8 bytes."""
    if not isinstance(text, str):
        raise TypeError("identifier must be str")

    check_unicode_version()

    trimmed = trim_white_space(text)
    if not trimmed:
        raise IdentifierError(CODE_ID_EMPTY)
    if contains_control_character(trimmed):
        raise IdentifierError(CODE_ID_CONTROL)
    if len(trimmed) > max_codepoints:
        raise IdentifierError(CODE_ID_TOO_LONG)

    normalized = unicodedata.normalize("NFKC", trimmed)
    folded = normalized.casefold()
    result = unicodedata.normalize("NFC", folded).encode("utf-8")
    if not result:
        raise IdentifierError(CODE_ID_EMPTY)
    if len(result) > IDENTIFIER_MAX_CANONICAL_BYTES:
        raise IdentifierError(CODE_ID_TOO_LONG)
    return result


def canonicalize_service(text: str) -> bytes:
    """Canonicalize a service identifier with ``idnorm-v1``.

    Parameters:
        text: Display text for the service; 1-256 code points after trimming.

    Returns:
        The canonical UTF-8 bytes used in the generation context.

    Raises:
        IdentifierError: If the identifier is empty, too long, or contains a control
            character. The message never echoes the input.
        UnsupportedVersionError: If the runtime Unicode tables are not 15.0.0.
        TypeError: If ``text`` is not ``str``.
    """
    return _canonicalize(text, SERVICE_MAX_CODEPOINTS)


def canonicalize_account(text: str) -> bytes:
    """Canonicalize an account identifier with ``idnorm-v1``.

    Parameters:
        text: Display text for the account; 1-320 code points after trimming.

    Returns:
        The canonical UTF-8 bytes used in the generation context.

    Raises:
        IdentifierError: If the identifier is empty, too long, or contains a control
            character. The message never echoes the input.
        UnsupportedVersionError: If the runtime Unicode tables are not 15.0.0.
        TypeError: If ``text`` is not ``str``.
    """
    return _canonicalize(text, ACCOUNT_MAX_CODEPOINTS)
