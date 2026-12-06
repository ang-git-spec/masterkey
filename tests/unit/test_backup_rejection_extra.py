"""Extra defensive-branch coverage for backup modules.

All values are synthetic and no backup or keyfile secret is written to the repository.
The tests exercise rejection guards and injected failures only.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from masterkey.backup import envelope as backup_envelope_module
from masterkey.backup import keyfile_export as keyfile_export_module
from masterkey.backup import service as backup_service
from masterkey.backup.envelope import BackupEnvelope, BackupSource, parse_backup_envelope
from masterkey.backup.keyfile_export import export_keyfile, verify_keyfile_backup
from masterkey.backup.service import _decrypt_backup, restore_backup, verify_backup
from masterkey.constants import BACKUP_MAX_FILE_BYTES
from masterkey.errors import (
    BackupContentError,
    BackupFormatError,
    KeyfileFormatError,
    StorageError,
    UnsupportedVersionError,
    VaultContentError,
)
from masterkey.keyfile.service import VerificationResult
from masterkey.secrets import Passphrase
from masterkey.vault import json_strict
from masterkey.vault.envelope import KdfProfile
from masterkey.vault.service import VaultSession
from masterkey.vault.storage import VaultPaths
from tests.vault_support import synthetic_content, synthetic_keyfile

VAULT_ID = bytes.fromhex("00112233445566778899aabbccddeeff")
BACKUP_ID = bytes.fromhex("ffeeddccbbaa99887766554433221100")
NONCE = bytes(range(12))
TAG = bytes(range(16))
PASSPHRASE = Passphrase.from_text("correct horse battery staple")


def _keyfile_id() -> bytes:
    return hashlib.sha256(synthetic_keyfile().to_bytes()).digest()


def _backup_envelope(**overrides: object) -> BackupEnvelope:
    values: dict[str, object] = {
        "format": "MKEYBACKUP",
        "envelope_version": 1,
        "cipher": "AES-256-GCM",
        "backup_id": BACKUP_ID,
        "created_unix": 1764835200,
        "source": BackupSource(vault_id=VAULT_ID, generation=42),
        "keyfile_id": _keyfile_id(),
        "kdf": KdfProfile.from_keyfile(synthetic_keyfile()),
        "nonce": NONCE,
        "ciphertext": b"synthetic-backup-ciphertext",
        "tag": TAG,
    }
    values.update(overrides)
    return BackupEnvelope(**values)  # type: ignore[arg-type]


def _session(tmp_path: Path) -> VaultSession:
    paths = VaultPaths.from_environment(
        data_home=tmp_path / "data",
        state_home=tmp_path / "state",
    )
    return VaultSession(
        paths,
        synthetic_keyfile(),
        PASSPHRASE,
        b"k" * 32,
        synthetic_content(),
    )


def _fake_envelope(
    *,
    vault_id_hex: str,
    generation: int,
    serialized: bytes = b"{}",
) -> SimpleNamespace:
    return SimpleNamespace(
        associated_data=lambda: b"aad",
        nonce=b"\x00" * 12,
        ciphertext=b"ct",
        tag=b"\x00" * 16,
        source=SimpleNamespace(vault_id_hex=vault_id_hex, generation=generation),
        serialize=lambda: serialized,
    )


def _patch_decrypt_inputs(
    monkeypatch: pytest.MonkeyPatch,
    *,
    envelope: SimpleNamespace,
    parse_content: object,
) -> None:
    monkeypatch.setattr(
        backup_service, "parse_backup_envelope", lambda data, keyfile=None: envelope
    )
    monkeypatch.setattr(backup_service, "derive_backup_key", lambda keyfile, passphrase: b"k" * 32)
    monkeypatch.setattr(backup_service, "decrypt_backup_content", lambda *args: b"plaintext")
    monkeypatch.setattr(backup_service, "parse_content", parse_content)


def test_backup_envelope_rejects_non_integer_version() -> None:
    with pytest.raises(BackupFormatError):
        _backup_envelope(envelope_version="1")


def test_backup_envelope_associated_data_length_invariant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(backup_envelope_module, "BACKUP_AAD_SIZE", 0)
    with pytest.raises(BackupFormatError):
        _backup_envelope().associated_data()


def test_parse_backup_envelope_rejects_wrong_format_and_cipher() -> None:
    payload = _backup_envelope().to_dict()
    payload["format"] = "OTHER"
    with pytest.raises(BackupFormatError):
        parse_backup_envelope(json_strict.serialize_strict(payload))

    payload = _backup_envelope().to_dict()
    payload["cipher"] = "OTHER"
    with pytest.raises(BackupFormatError):
        parse_backup_envelope(json_strict.serialize_strict(payload))


def test_parse_backup_envelope_rejects_oversized_serialization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    data = _backup_envelope().serialize()
    monkeypatch.setattr(
        BackupEnvelope, "serialize", lambda self: b"x" * (BACKUP_MAX_FILE_BYTES + 1)
    )
    with pytest.raises(BackupFormatError):
        parse_backup_envelope(data)


def test_export_keyfile_accepts_text_destination(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    destination = tmp_path / "exported.keyfile"
    keyfile = synthetic_keyfile()
    monkeypatch.setattr(keyfile_export_module, "load_keyfile", lambda path: keyfile)
    export_keyfile(keyfile, str(destination))
    assert destination.read_bytes() == keyfile.to_bytes()


def test_export_keyfile_rejects_byte_mismatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    destination = tmp_path / "exported.keyfile"
    keyfile = synthetic_keyfile()
    monkeypatch.setattr(
        keyfile_export_module,
        "load_keyfile",
        lambda path: synthetic_keyfile(material_byte=0x99),
    )
    with pytest.raises(KeyfileFormatError):
        export_keyfile(keyfile, destination)
    assert not destination.exists()


def test_export_keyfile_verifies_optional_passphrase(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    destination = tmp_path / "exported.keyfile"
    keyfile = synthetic_keyfile()
    monkeypatch.setattr(keyfile_export_module, "load_keyfile", lambda path: keyfile)
    monkeypatch.setattr(
        keyfile_export_module,
        "verify_keyfile",
        lambda exported, passphrase: VerificationResult(ok=True, error="none"),
    )
    export_keyfile(keyfile, destination, passphrase=PASSPHRASE)
    assert destination.exists()


def test_export_keyfile_ignores_missing_file_during_cleanup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    destination = tmp_path / "exported.keyfile"
    keyfile = synthetic_keyfile()
    monkeypatch.setattr(
        keyfile_export_module,
        "load_keyfile",
        lambda path: synthetic_keyfile(material_byte=0x99),
    )

    def missing(self: Path) -> None:
        raise FileNotFoundError()

    monkeypatch.setattr(Path, "unlink", missing)
    with pytest.raises(KeyfileFormatError):
        export_keyfile(keyfile, destination)


def test_verify_keyfile_backup_accepts_text_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    keyfile = synthetic_keyfile()
    monkeypatch.setattr(keyfile_export_module, "load_keyfile", lambda path: keyfile)
    result = verify_keyfile_backup(str(tmp_path / "synthetic.keyfile"))
    assert result == VerificationResult(ok=True, error="none")


def test_verify_keyfile_backup_verifies_optional_passphrase(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    keyfile = synthetic_keyfile()
    monkeypatch.setattr(keyfile_export_module, "load_keyfile", lambda path: keyfile)
    monkeypatch.setattr(
        keyfile_export_module,
        "verify_keyfile",
        lambda exported, passphrase: VerificationResult(ok=True, error="none"),
    )
    result = verify_keyfile_backup(tmp_path / "synthetic.keyfile", passphrase=PASSPHRASE)
    assert result.ok


def test_decrypt_backup_propagates_unsupported_content_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    envelope = _fake_envelope(vault_id_hex=VAULT_ID.hex(), generation=1)

    def raise_unsupported(*args: object, **kwargs: object) -> object:
        raise UnsupportedVersionError()

    _patch_decrypt_inputs(monkeypatch, envelope=envelope, parse_content=raise_unsupported)
    with pytest.raises(UnsupportedVersionError):
        _decrypt_backup(
            b"data",
            synthetic_keyfile(),
            PASSPHRASE,
            path=Path("synthetic.mkbackup"),
        )


def test_decrypt_backup_maps_content_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    envelope = _fake_envelope(vault_id_hex=VAULT_ID.hex(), generation=1)

    def raise_content(*args: object, **kwargs: object) -> object:
        raise VaultContentError()

    _patch_decrypt_inputs(monkeypatch, envelope=envelope, parse_content=raise_content)
    with pytest.raises(BackupContentError):
        _decrypt_backup(
            b"data",
            synthetic_keyfile(),
            PASSPHRASE,
            path=Path("synthetic.mkbackup"),
        )


def test_decrypt_backup_rejects_source_mismatch(monkeypatch: pytest.MonkeyPatch) -> None:
    envelope = _fake_envelope(vault_id_hex=VAULT_ID.hex(), generation=1)
    _patch_decrypt_inputs(
        monkeypatch,
        envelope=envelope,
        parse_content=lambda *args, **kwargs: synthetic_content(generation=2),
    )
    with pytest.raises(BackupContentError):
        _decrypt_backup(
            b"data",
            synthetic_keyfile(),
            PASSPHRASE,
            path=Path("synthetic.mkbackup"),
        )


def test_decrypt_backup_rejects_oversized_envelope(monkeypatch: pytest.MonkeyPatch) -> None:
    envelope = _fake_envelope(vault_id_hex=VAULT_ID.hex(), generation=1)
    _patch_decrypt_inputs(
        monkeypatch,
        envelope=envelope,
        parse_content=lambda *args, **kwargs: synthetic_content(generation=1),
    )
    monkeypatch.setattr(backup_service, "BACKUP_MAX_FILE_BYTES", 0)
    with pytest.raises(BackupFormatError):
        _decrypt_backup(
            b"data",
            synthetic_keyfile(),
            PASSPHRASE,
            path=Path("synthetic.mkbackup"),
        )


def test_verify_backup_accepts_text_path(tmp_path: Path) -> None:
    with pytest.raises(StorageError):
        verify_backup(str(tmp_path / "missing.mkbackup"), synthetic_keyfile(), PASSPHRASE)


def test_restore_backup_rejects_wrong_session_type(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        restore_backup(  # type: ignore[arg-type]
            object(),
            tmp_path / "missing.mkbackup",
            confirmed=True,
        )


def test_restore_backup_accepts_text_path(tmp_path: Path) -> None:
    session = _session(tmp_path)
    with pytest.raises(StorageError):
        restore_backup(session, str(tmp_path / "missing.mkbackup"), confirmed=True)


def test_restore_backup_rejects_backward_timestamp(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths = VaultPaths.from_environment(
        data_home=tmp_path / "data",
        state_home=tmp_path / "state",
    )
    current = synthetic_content(updated_at="2999-01-01T00:00:00Z")
    session = VaultSession(paths, synthetic_keyfile(), PASSPHRASE, b"k" * 32, current)
    envelope = _fake_envelope(vault_id_hex=current.vault_id, generation=1)
    monkeypatch.setattr(backup_service, "read_bounded", lambda *args, **kwargs: b"data")
    monkeypatch.setattr(
        backup_service,
        "_decrypt_backup",
        lambda *args, **kwargs: (envelope, synthetic_content(generation=1)),
    )
    with pytest.raises(VaultContentError):
        restore_backup(session, Path("synthetic.mkbackup"), confirmed=True)
