"""Extra defensive-branch coverage for vault modules.

All values are synthetic. These tests exercise rejection guards and injected
filesystem/state failures without changing storage formats or cryptographic rules.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path

import pytest

from masterkey.constants import MAX_GENERATION, VAULT_MAX_FILE_BYTES
from masterkey.errors import (
    ConfirmationRequiredError,
    StorageError,
    VaultContentError,
    VaultFormatError,
)
from masterkey.secrets import Passphrase
from masterkey.vault import aad as aad_module
from masterkey.vault import envelope as envelope_module
from masterkey.vault import json_strict, profile_store
from masterkey.vault import migration as migration_module
from masterkey.vault.aad import build_backup_aad, build_vault_aad
from masterkey.vault.content import Preferences, _policy_from_object
from masterkey.vault.envelope import KdfProfile, VaultEnvelope, parse_vault_envelope
from masterkey.vault.marker import parse_marker, read_marker
from masterkey.vault.migration import migrate_vault, plan_migration
from masterkey.vault.service import (
    VaultSession,
    _build_envelope,
    _read_marker_best_effort,
)
from masterkey.vault.storage import VaultPaths, ensure_vault_directories
from tests.vault_support import synthetic_content, synthetic_keyfile

VAULT_ID = bytes.fromhex("00112233445566778899aabbccddeeff")
NONCE = bytes(range(12))
TAG = bytes(range(16))
PASSPHRASE = Passphrase.from_text("correct horse battery staple")


def _keyfile_id() -> bytes:
    return hashlib.sha256(synthetic_keyfile().to_bytes()).digest()


def _vault_envelope(**overrides: object) -> VaultEnvelope:
    values: dict[str, object] = {
        "format": "MKEYVAULT",
        "envelope_version": 1,
        "cipher": "AES-256-GCM",
        "vault_id": VAULT_ID,
        "generation": 7,
        "keyfile_id": _keyfile_id(),
        "kdf": KdfProfile.from_keyfile(synthetic_keyfile()),
        "nonce": NONCE,
        "ciphertext": b"synthetic-ciphertext",
        "tag": TAG,
    }
    values.update(overrides)
    return VaultEnvelope(**values)  # type: ignore[arg-type]


def _paths(tmp_path: Path) -> VaultPaths:
    return VaultPaths.from_environment(
        data_home=tmp_path / "data",
        state_home=tmp_path / "state",
    )


def _session(tmp_path: Path) -> VaultSession:
    return VaultSession(
        _paths(tmp_path),
        synthetic_keyfile(),
        PASSPHRASE,
        b"k" * 32,
        synthetic_content(),
    )


def test_vault_aad_length_invariant(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(aad_module, "VAULT_AAD_SIZE", 0)
    with pytest.raises(AssertionError):
        build_vault_aad(1, b"\x00" * 16, 1, b"\x00" * 32, 1, 19, 3, 65536, 4)


def test_backup_aad_length_invariant(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(aad_module, "BACKUP_AAD_SIZE", 0)
    with pytest.raises(AssertionError):
        build_backup_aad(1, b"\x00" * 16, 0, b"\x00" * 16, 1, b"\x00" * 32, 1, 19, 3, 65536, 4)


def test_kdf_profile_from_keyfile_rejects_wrong_type() -> None:
    with pytest.raises(TypeError):
        KdfProfile.from_keyfile(object())  # type: ignore[arg-type]


def test_vault_envelope_rejects_non_integer_version() -> None:
    with pytest.raises(VaultFormatError):
        _vault_envelope(envelope_version="1")


def test_vault_envelope_associated_data_length_invariant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(envelope_module, "VAULT_AAD_SIZE", 0)
    with pytest.raises(VaultFormatError):
        _vault_envelope().associated_data()


def test_parse_vault_envelope_rejects_wrong_format_and_cipher() -> None:
    payload = _vault_envelope().to_dict()
    payload["format"] = "OTHER"
    with pytest.raises(VaultFormatError):
        parse_vault_envelope(json_strict.serialize_strict(payload))

    payload = _vault_envelope().to_dict()
    payload["cipher"] = "OTHER"
    with pytest.raises(VaultFormatError):
        parse_vault_envelope(json_strict.serialize_strict(payload))


def test_parse_vault_envelope_rejects_oversized_serialization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    data = _vault_envelope().serialize()
    monkeypatch.setattr(VaultEnvelope, "serialize", lambda self: b"x" * (VAULT_MAX_FILE_BYTES + 1))
    with pytest.raises(VaultFormatError):
        parse_vault_envelope(data)


def test_decode_standard_base64_rejects_non_canonical_text() -> None:
    with pytest.raises(json_strict.StrictJSONError):
        json_strict.decode_standard_base64("YR==", where="synthetic")


def test_parse_marker_re_raises_format_error() -> None:
    payload = {
        "marker_version": 2,
        "vault_id": "00" * 16,
        "generation": 1,
        "updated_unix": 0,
    }
    with pytest.raises(VaultFormatError):
        parse_marker(json_strict.serialize_strict(payload))


def test_read_marker_reports_non_missing_os_error(tmp_path: Path) -> None:
    directory = tmp_path / "marker"
    directory.mkdir()
    with pytest.raises(VaultFormatError):
        read_marker(directory)


def test_plan_migration_accepts_text_path(tmp_path: Path) -> None:
    path = tmp_path / "vault.mkvault"
    path.write_text('{"envelope_version":1}', encoding="utf-8")
    plan = plan_migration(str(path), artifact_kind="vault")
    assert plan.from_version == 1
    assert plan.to_version == 1
    assert plan.requires_confirmation is False


def test_migrate_vault_requires_confirmation_for_registered_upgrade(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths = _paths(tmp_path)
    paths.vault_path.parent.mkdir(parents=True, exist_ok=True)
    paths.vault_path.write_text('{"envelope_version":1}', encoding="utf-8")
    monkeypatch.setitem(migration_module._MIGRATIONS, ("vault", 1), 2)
    with pytest.raises(ConfirmationRequiredError):
        migrate_vault(paths, synthetic_keyfile(), PASSPHRASE, confirmed=False)


def test_profile_store_rejects_wrong_content_types() -> None:
    with pytest.raises(TypeError):
        profile_store.find_duplicate_profiles(object(), "Service", "account")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        profile_store.update_profile(  # type: ignore[arg-type]
            object(),
            "profile-id",
            service=None,
            account=None,
            policy=None,
            algorithm_version=None,
            confirmed=False,
            now="2026-12-01T09:00:00Z",
        )


def test_policy_from_object_accepts_single_codepoint_exclusions() -> None:
    record = _policy_from_object(
        {
            "length": 16,
            "categories": {
                "upper": True,
                "lower": True,
                "digits": True,
                "symbols": True,
            },
            "minimums": {"upper": 0, "lower": 0, "digits": 0, "symbols": 0},
            "excluded": ["A"],
        }
    )
    assert record.excluded == ("A",)


def test_vault_session_create_and_unlock_reject_wrong_path_type() -> None:
    with pytest.raises(TypeError):
        VaultSession.create(object(), synthetic_keyfile(), PASSPHRASE)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        VaultSession.unlock(object(), synthetic_keyfile(), PASSPHRASE)  # type: ignore[arg-type]


def test_recover_prior_copy_refuses_when_current_vault_exists(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    paths.vault_path.parent.mkdir(parents=True, exist_ok=True)
    paths.vault_path.write_text("synthetic", encoding="utf-8")
    with pytest.raises(StorageError):
        VaultSession.recover_prior_copy(paths, synthetic_keyfile(), PASSPHRASE)


def test_set_preferences_rejects_wrong_type_and_ignores_equal_value(
    tmp_path: Path,
) -> None:
    session = _session(tmp_path)
    with pytest.raises(TypeError):
        session.set_preferences(object())  # type: ignore[arg-type]
    assert session.set_preferences(Preferences()) is None


def test_generate_rejects_unknown_profile_id(tmp_path: Path) -> None:
    with pytest.raises(KeyError):
        _session(tmp_path).generate("missing-profile")


def test_lock_handles_non_bytearray_key_and_clears_session(tmp_path: Path) -> None:
    session = _session(tmp_path)
    object.__setattr__(session, "_k_vault", b"k" * 32)
    session.lock()
    with pytest.raises(StorageError):
        _ = session.content


def test_lock_closes_passphrase(tmp_path: Path) -> None:
    """Locking overwrites the passphrase buffer before dropping its reference."""
    paths = _paths(tmp_path)
    passphrase = Passphrase.from_text("correct horse battery staple")
    session = VaultSession(
        paths,
        synthetic_keyfile(),
        passphrase,
        b"k" * 32,
        synthetic_content(),
    )
    assert not passphrase._closed
    session.lock()
    assert passphrase._closed is True
    assert passphrase._buffer == bytearray(len(passphrase._buffer))
    with pytest.raises(StorageError):
        _ = session.content


def test_lock_is_idempotent_second_lock_skips_close(tmp_path: Path) -> None:
    """Locking an already-locked session skips passphrase close (passphrase is None).

    Covers the False branch of the isinstance guard in VaultSession.lock().
    """
    paths = _paths(tmp_path)
    passphrase = Passphrase.from_text("correct horse battery staple")
    session = VaultSession(
        paths,
        synthetic_keyfile(),
        passphrase,
        b"k" * 32,
        synthetic_content(),
    )
    session.lock()
    assert passphrase._closed is True
    # Second lock: self._passphrase is None, so close() is not called.
    session.lock()
    assert passphrase._closed is True
    assert passphrase._buffer == bytearray(len(passphrase._buffer))
    with pytest.raises(StorageError):
        _ = session.content


def test_vault_key_value_returns_bytes(tmp_path: Path) -> None:
    session = _session(tmp_path)
    assert session._vault_key_value() == b"k" * 32


def test_write_exact_rejects_generation_above_limit(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    ensure_vault_directories(paths)
    session = _session(tmp_path)
    content = synthetic_content()
    object.__setattr__(content, "generation", MAX_GENERATION + 1)
    with pytest.raises(VaultContentError):
        session._write_exact(content)


def test_persist_restore_rejects_generation_above_limit(tmp_path: Path) -> None:
    session = _session(tmp_path)
    content = synthetic_content()
    object.__setattr__(content, "generation", MAX_GENERATION + 1)
    with pytest.raises(VaultContentError):
        session._persist_restore(content)


def test_persist_restore_rejects_backward_timestamp(tmp_path: Path) -> None:
    current = synthetic_content(updated_at="2026-12-02T10:00:00Z")
    session = VaultSession(
        _paths(tmp_path),
        synthetic_keyfile(),
        PASSPHRASE,
        b"k" * 32,
        current,
    )
    restored = synthetic_content(generation=2)
    with pytest.raises(VaultContentError):
        session._persist_restore(restored, now=datetime(2020, 1, 1, tzinfo=UTC))


def test_build_envelope_rejects_generation_above_limit() -> None:
    content = synthetic_content()
    object.__setattr__(content, "generation", MAX_GENERATION + 1)
    with pytest.raises(VaultContentError):
        _build_envelope(content, synthetic_keyfile(), b"k" * 32)


def test_read_marker_best_effort_treats_malformed_marker_as_absent(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    paths.marker_path.mkdir(parents=True)
    assert _read_marker_best_effort(paths) is None
