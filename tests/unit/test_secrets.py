"""T019: passphrase bounds, redaction, buffer clearing, and weakness warnings."""

from __future__ import annotations

import unicodedata

import pytest

from masterkey.errors import PassphraseError
from masterkey.secrets import (
    REASON_COMMON_PHRASE,
    REASON_LOW_VARIETY,
    REASON_REPEATED_PATTERN,
    REASON_SHORT,
    Passphrase,
    assess_passphrase,
)


def test_passphrase_codepoint_bounds() -> None:
    with pytest.raises(PassphraseError):
        Passphrase.from_text("a" * 11)
    assert Passphrase.from_text("a" * 12) is not None
    assert Passphrase.from_text("a" * 1024) is not None
    with pytest.raises(PassphraseError):
        Passphrase.from_text("a" * 1025)


def test_passphrase_byte_bound_at_the_codepoint_limit() -> None:
    four_byte = "\U0001f600" * 1024
    assert len(four_byte.encode("utf-8")) == 4096
    assert Passphrase.from_text(four_byte) is not None


def test_passphrase_is_not_trimmed() -> None:
    passphrase = Passphrase.from_text(" " * 12)
    assert passphrase._secret_bytes() == b" " * 12


def test_passphrase_is_nfc_normalized() -> None:
    decomposed = "e\u0301" * 6
    passphrase = Passphrase.from_text(decomposed)
    assert passphrase._secret_bytes().decode("utf-8") == unicodedata.normalize("NFC", decomposed)


def test_passphrase_repr_and_str_are_redacted() -> None:
    passphrase = Passphrase.from_text("synthetic secret value")
    assert "synthetic" not in repr(passphrase)
    assert "synthetic" not in str(passphrase)
    assert repr(passphrase) == "Passphrase(<redacted>)"


def test_close_overwrites_the_buffer_and_blocks_access() -> None:
    passphrase = Passphrase.from_text("synthetic secret value")
    passphrase.close()
    assert passphrase._buffer == bytearray(len(passphrase._buffer))
    with pytest.raises(ValueError):
        passphrase._secret_bytes()


def test_non_string_passphrase_is_rejected() -> None:
    with pytest.raises(TypeError):
        Passphrase.from_text(b"bytes")  # type: ignore[arg-type]


def test_strong_passphrase_has_no_warning() -> None:
    warning = assess_passphrase(Passphrase.from_text("correct horse battery staple"))
    assert warning.is_weak is False
    assert warning.reasons == ()


def test_short_and_common_passphrase_reports_both_reasons() -> None:
    warning = assess_passphrase(Passphrase.from_text("password1234"))
    assert warning.is_weak is True
    assert warning.reasons == (REASON_SHORT, REASON_COMMON_PHRASE)


def test_low_variety_and_repeated_pattern_are_reported_in_order() -> None:
    warning = assess_passphrase(Passphrase.from_text("aaaaaaaaaaaa"))
    assert warning.reasons == (REASON_SHORT, REASON_LOW_VARIETY, REASON_REPEATED_PATTERN)


def test_warning_never_contains_the_passphrase() -> None:
    secret = "password1234"
    warning = assess_passphrase(Passphrase.from_text(secret))
    assert secret not in repr(warning)
    assert secret not in str(warning)
