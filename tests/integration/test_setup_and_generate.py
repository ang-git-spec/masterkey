"""T037: end-to-end setup, verification, and deterministic generation."""

from __future__ import annotations

import stat
import tempfile
from pathlib import Path

import pytest

from masterkey import (
    Passphrase,
    PasswordPolicy,
    ServiceProfile,
    assess_passphrase,
    create_keyfile,
    generate_password,
    load_keyfile,
    verify_keyfile,
)
from masterkey.errors import AuthenticationError
from tests.support import require_argon2, require_unicode_15

PASSPHRASE = "correct horse battery staple"
OTHER_PASSPHRASE = "another synthetic passphrase 123"


def _profile() -> ServiceProfile:
    return ServiceProfile(
        service="Example Mail",
        account="alice@example.invalid",
        policy=PasswordPolicy.default(),
    )


def test_create_verify_and_generate_twice() -> None:
    require_argon2()
    require_unicode_15()
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "synthetic.keyfile"
        passphrase = Passphrase.from_text(PASSPHRASE)
        keyfile = create_keyfile(passphrase, path)

        assert path.stat().st_size == 144
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert verify_keyfile(keyfile, passphrase).ok

        first = generate_password(keyfile, passphrase, _profile())
        second = generate_password(load_keyfile(path), passphrase, _profile())
        assert first.value == second.value
        assert len(first.value) == 16
        assert first.value not in path.read_bytes().decode("latin-1")


def test_changed_secret_produces_no_password() -> None:
    require_argon2()
    require_unicode_15()
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "synthetic.keyfile"
        passphrase = Passphrase.from_text(PASSPHRASE)
        keyfile = create_keyfile(passphrase, path)

        wrong = Passphrase.from_text(OTHER_PASSPHRASE)
        assert not verify_keyfile(keyfile, wrong).ok
        with pytest.raises(AuthenticationError):
            generate_password(keyfile, wrong, _profile())

        with tempfile.TemporaryDirectory() as other_directory:
            other_path = Path(other_directory) / "other.keyfile"
            other = create_keyfile(wrong, other_path)
            with pytest.raises(AuthenticationError):
                generate_password(other, passphrase, _profile())


def test_weak_passphrase_warns_without_blocking() -> None:
    require_argon2()
    require_unicode_15()
    weak = Passphrase.from_text("password1234")
    warning = assess_passphrase(weak)
    assert warning.is_weak
    assert "COMMON_PHRASE" in warning.reasons

    with tempfile.TemporaryDirectory() as directory:
        keyfile = create_keyfile(weak, Path(directory) / "weak.keyfile")
        assert verify_keyfile(keyfile, weak).ok
        assert generate_password(keyfile, weak, _profile()).value


def test_strong_passphrase_has_no_warning() -> None:
    warning = assess_passphrase(Passphrase.from_text(PASSPHRASE))
    assert warning.is_weak is False
    assert warning.reasons == ()
