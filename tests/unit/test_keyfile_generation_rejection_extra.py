"""Extra defensive-branch coverage for keyfile and generation modules.

The tests use synthetic values and injected failures only. They do not alter the keyfile
format, KDF parameters, or deterministic generation behavior.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from masterkey.errors import (
    AuthenticationError,
    InternalStreamError,
    KeyfileFormatError,
    KeyfileIntegrityError,
    StorageError,
    UnsupportedVersionError,
)
from masterkey.generation import stream as stream_module
from masterkey.generation.generator import GenerationTrace, generate_password
from masterkey.generation.stream import KeyStream
from masterkey.keyfile import service as keyfile_service
from masterkey.keyfile.format import Keyfile, VerificationRecord, serialize_keyfile
from masterkey.keyfile.service import (
    VerificationResult,
    _atomic_write,
    _authenticate,
    _remove_quietly,
    create_keyfile,
    load_keyfile,
    verify_keyfile,
)
from masterkey.policy.model import PasswordPolicy
from masterkey.profiles.model import ServiceProfile
from masterkey.secrets import Passphrase
from tests.vault_support import synthetic_keyfile

PASSPHRASE = Passphrase.from_text("correct horse battery staple")


def test_verification_record_rejects_non_default_covered_range() -> None:
    with pytest.raises(KeyfileFormatError):
        VerificationRecord(tag=b"\x00" * 32, covered_bytes=range(0, 79))


def test_keyfile_rejects_wrong_magic_and_unsupported_versions() -> None:
    with pytest.raises(KeyfileFormatError):
        Keyfile(magic=b"BADMAGIC")
    with pytest.raises(UnsupportedVersionError):
        Keyfile(kdf_id=2)
    with pytest.raises(UnsupportedVersionError):
        Keyfile(kdf_version=18)


def test_serialize_keyfile_rejects_wrong_type() -> None:
    with pytest.raises(TypeError):
        serialize_keyfile(object())  # type: ignore[arg-type]


def test_load_keyfile_accepts_text_path(tmp_path: Path) -> None:
    path = tmp_path / "synthetic.keyfile"
    path.write_bytes(synthetic_keyfile().to_bytes())
    with pytest.raises(KeyfileIntegrityError):
        load_keyfile(str(path))


def test_authenticate_rejects_wrong_types() -> None:
    with pytest.raises(TypeError):
        _authenticate(object(), PASSPHRASE)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        _authenticate(synthetic_keyfile(), object())  # type: ignore[arg-type]


def test_verify_keyfile_maps_format_and_version_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_format(keyfile: Keyfile, passphrase: Passphrase) -> bytes:
        raise KeyfileFormatError()

    monkeypatch.setattr(keyfile_service, "_authenticate", fail_format)
    result = verify_keyfile(synthetic_keyfile(), PASSPHRASE)
    assert result == VerificationResult(ok=False, error="keyfile_format")

    def fail_version(keyfile: Keyfile, passphrase: Passphrase) -> bytes:
        raise UnsupportedVersionError()

    monkeypatch.setattr(keyfile_service, "_authenticate", fail_version)
    result = verify_keyfile(synthetic_keyfile(), PASSPHRASE)
    assert result == VerificationResult(ok=False, error="unsupported_version")


def test_atomic_write_closes_descriptor_and_ignores_missing_temp(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(*args: object, **kwargs: object) -> None:
        raise OSError("synthetic failure")

    def missing(*args: object, **kwargs: object) -> None:
        raise FileNotFoundError()

    monkeypatch.setattr(keyfile_service.os, "fchmod", fail)
    monkeypatch.setattr(keyfile_service.os, "unlink", missing)
    target = tmp_path / "output.keyfile"
    with pytest.raises(StorageError):
        _atomic_write(target, b"synthetic")


def test_create_keyfile_rejects_wrong_params_type(
    tmp_path: Path,
) -> None:
    with pytest.raises(TypeError):
        create_keyfile(PASSPHRASE, tmp_path / "synthetic.keyfile", params=object())  # type: ignore[arg-type]


def test_create_keyfile_removes_file_when_verification_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(keyfile_service, "derive_k_pw", lambda *args, **kwargs: b"k" * 32)
    monkeypatch.setattr(
        keyfile_service,
        "verify_keyfile",
        lambda keyfile, passphrase: VerificationResult(ok=False, error="authentication"),
    )
    path = tmp_path / "synthetic.keyfile"
    with pytest.raises(AuthenticationError):
        create_keyfile(PASSPHRASE, path)
    assert not path.exists()


def test_remove_quietly_ignores_missing_file(tmp_path: Path) -> None:
    _remove_quietly(tmp_path / "absent.keyfile")


def test_generation_trace_repr_is_redacted() -> None:
    trace = GenerationTrace(
        pre_shuffle="abcdef",
        password="secret-value",
        fill_words=(),
        shuffle_words=(),
    )
    assert "secret-value" not in repr(trace)


def test_generate_password_rejects_wrong_argument_types() -> None:
    profile = ServiceProfile(
        service="Example Mail",
        account="alice@example.invalid",
        policy=PasswordPolicy.default(),
    )
    with pytest.raises(TypeError):
        generate_password(object(), PASSPHRASE, profile)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        generate_password(synthetic_keyfile(), object(), profile)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        generate_password(synthetic_keyfile(), PASSPHRASE, object())  # type: ignore[arg-type]


def test_generate_password_rejects_unsupported_algorithm_version() -> None:
    profile = ServiceProfile(
        service="Example Mail",
        account="alice@example.invalid",
        policy=PasswordPolicy.default(),
    )
    object.__setattr__(profile, "algorithm_version", 2)
    with pytest.raises(UnsupportedVersionError):
        generate_password(synthetic_keyfile(), PASSPHRASE, profile)


def test_uniform_index_rejection_bound_is_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(stream_module, "_MAX_REJECTION_DRAWS", 0)
    with pytest.raises(InternalStreamError):
        KeyStream(b"k" * 32, b"ctx", 1).uniform_index(2)
