"""T039: backup metadata, counter, and restore-arithmetic unit cases."""

from __future__ import annotations

import tempfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from masterkey.backup.service import BackupInfo, _build_backup_envelope, _unix_seconds
from masterkey.constants import MAX_BACKUP_COUNTER
from masterkey.errors import BackupFormatError, VaultContentError
from masterkey.secrets import Passphrase
from masterkey.vault.content import Preferences, VaultContent
from masterkey.vault.crypto import decrypt_backup_content
from masterkey.vault.marker import write_marker
from masterkey.vault.service import VaultSession, _build_envelope
from masterkey.vault.storage import (
    VaultPaths,
    atomic_write_vault,
    ensure_vault_directories,
)
from tests.vault_support import synthetic_content, synthetic_keyfile

CREATED = "2026-12-01T09:00:00Z"
LATER = "2026-12-01T10:00:00Z"
LATEST = "2026-12-01T11:00:00Z"
KEY = bytes.fromhex("ab" * 32)


def test_backup_info_validates_metadata() -> None:
    info = BackupInfo(
        backup_id="ffeeddccbbaa99887766554433221100",
        path=Path("/tmp/synthetic.mkbackup"),
        created_unix=1764835200,
        source_vault_id="00112233445566778899aabbccddeeff",
        source_generation=42,
    )
    assert info.source_generation == 42
    bad_values = [
        {"backup_id": "FF" * 16},
        {"backup_id": "00"},
        {"path": "not-a-path"},
        {"created_unix": -1},
        {"created_unix": True},
        {"source_vault_id": "zz" * 16},
        {"source_generation": 0},
        {"source_generation": 2**32},
    ]
    for overrides in bad_values:
        values = {
            "backup_id": info.backup_id,
            "path": info.path,
            "created_unix": info.created_unix,
            "source_vault_id": info.source_vault_id,
            "source_generation": info.source_generation,
        }
        values.update(overrides)
        with pytest.raises(ValueError):
            BackupInfo(**values)  # type: ignore[arg-type]


def test_unix_seconds_handles_naive_and_out_of_range_values() -> None:
    aware = datetime(2026, 12, 4, 0, 0, 0, tzinfo=timezone.utc)
    naive = datetime(2026, 12, 4, 0, 0, 0)
    assert _unix_seconds(aware) == _unix_seconds(naive)
    with pytest.raises(BackupFormatError):
        _unix_seconds(datetime(1960, 1, 1, tzinfo=timezone.utc))


def test_backup_envelope_encrypts_and_binds_source_metadata() -> None:
    content = synthetic_content(generation=9)
    keyfile = synthetic_keyfile()
    backup_id = bytes.fromhex("ffeeddccbbaa99887766554433221100")
    envelope = _build_backup_envelope(
        content,
        keyfile,
        KEY,
        backup_id=backup_id,
        created_unix=1764835200,
        source_generation=content.generation,
    )
    assert envelope.backup_id == backup_id
    assert envelope.source.vault_id_hex == content.vault_id
    assert envelope.source.generation == 9
    assert envelope.created_unix == 1764835200
    from masterkey.vault.content import serialize_content

    plaintext = decrypt_backup_content(
        KEY,
        envelope.associated_data(),
        envelope.nonce,
        envelope.ciphertext,
        envelope.tag,
    )
    assert plaintext == serialize_content(content)


def _session(root: Path) -> VaultSession:
    paths = VaultPaths.from_environment(
        data_home=root / "data", state_home=root / "state"
    )
    ensure_vault_directories(paths)
    keyfile = synthetic_keyfile()
    content = synthetic_content(created_at=CREATED, updated_at=CREATED)
    atomic_write_vault(paths, _build_envelope(content, keyfile, KEY).serialize())
    write_marker(paths.marker_path, vault_id=content.vault_id, generation=content.generation)
    return VaultSession(paths, keyfile, Passphrase.from_text("synthetic passphrase"), KEY, content)


def test_ordinary_counter_write_increments_generation_and_counter() -> None:
    with tempfile.TemporaryDirectory() as directory:
        session = _session(Path(directory))
        next_content = session._next_ordinary(
            backup_counter=session.content.backup_counter + 1,
            now=datetime.fromisoformat(LATEST.replace("Z", "+00:00")),
        )
        assert next_content.generation == session.content.generation + 1
        assert next_content.backup_counter == session.content.backup_counter + 1
        assert next_content.updated_at == LATEST
        for value in (-1, MAX_BACKUP_COUNTER + 1, True):
            with pytest.raises(VaultContentError):
                session._next_ordinary(backup_counter=value)


def test_persist_restore_preserves_previous_vault_and_advances_generation() -> None:
    with tempfile.TemporaryDirectory() as directory:
        session = _session(Path(directory))
        current = session.content
        candidate = VaultContent(
            content_version=current.content_version,
            vault_id=current.vault_id,
            generation=current.generation + 5,
            backup_counter=current.backup_counter + 2,
            created_at=current.created_at,
            updated_at=LATEST,
            profiles=(),
            preferences=Preferences(),
        )
        restored = session._persist_restore(candidate)
        assert restored.generation == current.generation + 5
        assert restored.backup_counter == current.backup_counter + 2
        assert restored.created_at == current.created_at
        assert session.paths.pre_restore_path.is_file()
        reread = VaultSession(
            session.paths,
            synthetic_keyfile(),
            Passphrase.from_text("synthetic passphrase"),
            KEY,
            restored,
        )
        assert reread.content == restored


def test_persist_restore_rejects_backward_or_foreign_state() -> None:
    with tempfile.TemporaryDirectory() as directory:
        session = _session(Path(directory))
        current = session.content
        with pytest.raises(VaultContentError):
            session._persist_restore(
                VaultContent(
                    content_version=1,
                    vault_id=current.vault_id,
                    generation=current.generation,
                    backup_counter=0,
                    created_at=current.created_at,
                    updated_at=LATEST,
                    profiles=(),
                    preferences=Preferences(),
                )
            )
        with pytest.raises(VaultContentError):
            session._persist_restore(
                VaultContent(
                    content_version=1,
                    vault_id="ff" * 16,
                    generation=current.generation + 1,
                    backup_counter=0,
                    created_at=current.created_at,
                    updated_at=LATEST,
                    profiles=(),
                    preferences=Preferences(),
                )
            )
        with pytest.raises(VaultContentError):
            session._persist_restore(
                VaultContent(
                    content_version=1,
                    vault_id=current.vault_id,
                    generation=current.generation + 1,
                    backup_counter=0,
                    created_at=current.created_at,
                    updated_at="2026-11-30T00:00:00Z",
                    profiles=(),
                    preferences=Preferences(),
                )
            )
