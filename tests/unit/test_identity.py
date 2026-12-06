"""T019/T021: idnorm-v1 order, trimming, rejection, and Unicode drift gate."""

from __future__ import annotations

import unicodedata

import pytest

from masterkey.errors import (
    CODE_ID_CONTROL,
    CODE_ID_EMPTY,
    CODE_ID_TOO_LONG,
    CODE_UNSUPPORTED_UNICODE,
    IdentifierError,
    UnsupportedVersionError,
)
from masterkey.identity.canonicalize import (
    canonicalize_account,
    canonicalize_service,
    check_unicode_version,
    contains_control_character,
    trim_white_space,
)
from tests.support import iter_vectors, require_unicode_15


def test_trim_white_space_uses_the_pinned_property_table() -> None:
    assert trim_white_space("\u00a0\u3000 example \u2003\u2028") == "example"
    assert trim_white_space("\x1c example \x1c") == "\x1c example \x1c"
    assert trim_white_space("") == ""


def test_control_character_detection_covers_c0_c1_and_del() -> None:
    assert contains_control_character("\x00")
    assert contains_control_character("\x1f")
    assert contains_control_character("\x7f")
    assert contains_control_character("\x80")
    assert contains_control_character("\x9f")
    assert not contains_control_character("example \u00e9")


def test_unicode_drift_gate() -> None:
    if unicodedata.unidata_version == "15.0.0":
        check_unicode_version()
        return
    with pytest.raises(UnsupportedVersionError) as caught:
        check_unicode_version()
    assert caught.value.code == CODE_UNSUPPORTED_UNICODE
    with pytest.raises(UnsupportedVersionError):
        canonicalize_service("Example")


def test_canonicalization_vectors() -> None:
    require_unicode_15()
    for vector in iter_vectors("canonicalization-0"):
        inputs = vector["inputs"]
        expected = vector["expected"]
        assert canonicalize_service(inputs["service"]).hex() == expected["canonical_service_hex"]
        assert canonicalize_account(inputs["account"]).hex() == expected["canonical_account_hex"]


def test_canonicalization_rejection_vectors() -> None:
    require_unicode_15()
    for vector in iter_vectors("canonicalization-reject-"):
        inputs = vector["inputs"]
        expected = vector["expected"]["error_code"]
        service, account = inputs["service"], inputs["account"]
        target, value = (
            (canonicalize_account, account)
            if expected == "ID_TOO_LONG" and len(account) > 320
            else (canonicalize_service, service)
        )
        with pytest.raises(IdentifierError) as caught:
            target(value)
        assert caught.value.code == expected


def test_idnorm_order_nfkc_then_casefold_then_nfc() -> None:
    require_unicode_15()
    assert canonicalize_service("Stra\u00dfe") == b"strasse"
    assert canonicalize_service("\uff21\uff22\uff23") == b"abc"
    assert canonicalize_service("Cafe\u0301") == unicodedata.normalize(
        "NFC", "Cafe\u0301"
    ).casefold().encode("utf-8")
    assert canonicalize_account("\u0130stanbul") == unicodedata.normalize(
        "NFC", "\u0130stanbul"
    ).casefold().encode("utf-8")


def test_identifier_limits_and_controls() -> None:
    require_unicode_15()
    with pytest.raises(IdentifierError) as caught:
        canonicalize_service("   ")
    assert caught.value.code == CODE_ID_EMPTY
    with pytest.raises(IdentifierError) as caught:
        canonicalize_service("bad\x00name")
    assert caught.value.code == CODE_ID_CONTROL
    with pytest.raises(IdentifierError) as caught:
        canonicalize_service("a" * 257)
    assert caught.value.code == CODE_ID_TOO_LONG
    with pytest.raises(IdentifierError) as caught:
        canonicalize_account("a" * 321)
    assert caught.value.code == CODE_ID_TOO_LONG


def test_non_string_identifier_is_rejected() -> None:
    with pytest.raises(TypeError):
        canonicalize_service(b"bytes")  # type: ignore[arg-type]
