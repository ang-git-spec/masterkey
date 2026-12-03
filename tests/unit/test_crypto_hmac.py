"""T015: HMAC-SHA-256 vectors and constant-time comparison."""

from __future__ import annotations

import pytest

from masterkey.crypto.hmac import constant_time_compare, hmac_sha256, verify_tag


def test_rfc4231_case_1() -> None:
    tag = hmac_sha256(b"\x0b" * 20, b"Hi There")
    assert tag.hex() == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"


def test_rfc4231_case_2() -> None:
    tag = hmac_sha256(b"Jefe", b"what do ya want for nothing?")
    assert tag.hex() == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"


def test_rfc4231_case_3() -> None:
    tag = hmac_sha256(b"\xaa" * 20, b"\xdd" * 50)
    assert tag.hex() == "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"


def test_constant_time_compare_equality_and_inequality() -> None:
    assert constant_time_compare(b"same", b"same")
    assert not constant_time_compare(b"same", b"diff")
    assert not constant_time_compare(b"short", b"longer")
    assert constant_time_compare(b"", b"")


def test_verify_tag_accepts_only_the_exact_tag() -> None:
    tag = hmac_sha256(b"key", b"message")
    assert verify_tag(b"key", b"message", tag)
    assert not verify_tag(b"key", b"message", b"\x00" * 32)
    assert not verify_tag(b"other", b"message", tag)


def test_non_bytes_inputs_are_rejected() -> None:
    with pytest.raises(TypeError):
        hmac_sha256("key", b"message")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        constant_time_compare("a", b"a")  # type: ignore[arg-type]
