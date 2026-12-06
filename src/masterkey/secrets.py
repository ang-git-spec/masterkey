"""Opaque master-passphrase wrapper and non-blocking weakness assessment.

The passphrase is stored as NFC UTF-8 bytes in a mutable buffer. It is never returned by
``repr()``, ``str()``, or an exception message. :meth:`Passphrase.close` overwrites the
buffer on a best-effort basis; Python may retain copies in memory, swap, or crash dumps,
so erasure is not guaranteed.

Weakness assessment implements research decision R-16. It is advisory only: a weak but
valid passphrase produces a :class:`PassphraseWarning` and is never rejected.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from masterkey.constants import (
    PASSPHRASE_MAX_BYTES,
    PASSPHRASE_MAX_CODEPOINTS,
    PASSPHRASE_MIN_CODEPOINTS,
)
from masterkey.errors import PassphraseError
from masterkey.identity.canonicalize import trim_white_space

REASON_SHORT = "SHORT"
REASON_LOW_VARIETY = "LOW_VARIETY"
REASON_REPEATED_PATTERN = "REPEATED_PATTERN"
REASON_COMMON_PHRASE = "COMMON_PHRASE"

REASON_ORDER: tuple[str, ...] = (
    REASON_SHORT,
    REASON_LOW_VARIETY,
    REASON_REPEATED_PATTERN,
    REASON_COMMON_PHRASE,
)

_WEAK_LIST_PATH = Path(__file__).with_name("data") / "weak_passphrases.txt"


@dataclass(frozen=True)
class PassphraseWarning:
    """Non-blocking weakness result for a passphrase that meets the bounds.

    Attributes:
        is_weak: ``True`` exactly when ``reasons`` is non-empty.
        reasons: Zero to four distinct stable codes, in the documented order. Never
            contains the passphrase or any part of it.
    """

    is_weak: bool
    reasons: tuple[str, ...]


class Passphrase:
    """Opaque wrapper for a master passphrase.

    The value is stored as NFC UTF-8 bytes in a mutable buffer. It is never returned by
    ``repr()``, ``str()``, or an exception message. ``close()`` overwrites the buffer on
    a best-effort basis; Python may retain copies in memory, swap, or crash dumps, so
    erasure is not guaranteed.

    Parameters:
        buffer: Internal NFC UTF-8 bytes. Use :meth:`from_text` instead of calling the
            constructor directly.
    """

    __slots__ = ("_buffer", "_closed")

    def __init__(self, buffer: bytearray) -> None:
        """Initialize from internal NFC UTF-8 bytes.

        Parameters:
            buffer: Internal NFC UTF-8 bytes. Use :meth:`from_text` instead of calling
                the constructor directly.
        """
        self._buffer = buffer
        self._closed = False

    @classmethod
    def from_text(cls, text: str) -> Passphrase:
        """Validate user input and construct an opaque passphrase.

        Parameters:
            text: Raw user input. Bounds are measured before NFC normalization; no
                trimming is performed.

        Returns:
            A passphrase holding the NFC UTF-8 form of ``text``.

        Raises:
            PassphraseError: If the input is not 12-1024 code points or exceeds 4096
                UTF-8 bytes.
            TypeError: If ``text`` is not ``str``.
        """
        if not isinstance(text, str):
            raise TypeError("passphrase must be str")
        if not (PASSPHRASE_MIN_CODEPOINTS <= len(text) <= PASSPHRASE_MAX_CODEPOINTS):
            raise PassphraseError()
        try:
            encoded = text.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise PassphraseError() from exc
        if len(encoded) > PASSPHRASE_MAX_BYTES:
            raise PassphraseError()
        nfc = unicodedata.normalize("NFC", text)
        return cls(bytearray(nfc.encode("utf-8")))

    def _secret_bytes(self) -> bytes:
        """Return a copy of the stored NFC UTF-8 bytes for a cryptographic operation.

        Returns:
            The passphrase bytes. The caller MUST NOT log or persist them.

        Raises:
            ValueError: If the passphrase has been closed.
        """
        if self._closed:
            raise ValueError("passphrase is closed")
        return bytes(self._buffer)

    def close(self) -> None:
        """Overwrite the internal buffer with zeros on a best-effort basis."""
        for index in range(len(self._buffer)):
            self._buffer[index] = 0
        self._closed = True

    def __repr__(self) -> str:
        """Return a redacted representation that never contains the value."""
        return "Passphrase(<redacted>)"

    def __str__(self) -> str:
        """Return a redacted string that never contains the value."""
        return "Passphrase(<redacted>)"


def _has_repeated_pattern(text: str) -> bool:
    """Return ``True`` for a repeated pattern covering at least 8 code points."""
    length = len(text)
    for period in range(1, 5):
        if period * 2 > length:
            break
        for start in range(0, length - 2 * period + 1):
            repeats = 1
            position = start
            while (
                position + 2 * period <= length
                and text[position : position + period]
                == text[position + period : position + 2 * period]
            ):
                repeats += 1
                position += period
            if repeats * period >= 8:
                return True
    return False


@lru_cache(maxsize=1)
def _load_weak_passphrases() -> frozenset[str]:
    """Load the bundled weak-passphrase list once.

    Returns:
        The set of NFC, case-folded, lowercased entries.

    Raises:
        OSError: If the bundled data file cannot be read. Packaging defects are not
            silently ignored.
    """
    text = _WEAK_LIST_PATH.read_text(encoding="utf-8")
    entries: set[str] = set()
    for line in text.splitlines():
        entry = line.strip()
        if entry and not entry.startswith("#"):
            entries.add(unicodedata.normalize("NFC", entry.casefold()))
    return frozenset(entries)


def assess_passphrase(passphrase: Passphrase) -> PassphraseWarning:
    """Assess a valid passphrase for documented weakness heuristics.

    Parameters:
        passphrase: A passphrase that already satisfies the input bounds.

    Returns:
        A warning whose ``reasons`` use the stable codes ``SHORT``, ``LOW_VARIETY``,
        ``REPEATED_PATTERN``, and ``COMMON_PHRASE`` in that order.

    Raises:
        ValueError: If the passphrase has been closed.
    """
    text = passphrase._secret_bytes().decode("utf-8")

    reasons: list[str] = []
    if len(text) < 16:
        reasons.append(REASON_SHORT)
    if len(set(text)) < 6:
        reasons.append(REASON_LOW_VARIETY)
    if _has_repeated_pattern(text):
        reasons.append(REASON_REPEATED_PATTERN)
    normalized = unicodedata.normalize("NFC", trim_white_space(text).casefold())
    if normalized in _load_weak_passphrases():
        reasons.append(REASON_COMMON_PHRASE)

    return PassphraseWarning(is_weak=bool(reasons), reasons=tuple(reasons))
