"""T027: create, close, reopen, unlock, and fail closed on bad input."""

from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from masterkey.constants import VAULT_MAX_FILE_BYTES
from masterkey.errors import (
    CODE_UNSUPPORTED_CONTENT_VERSION,
    CODE_VAULT_ALREADY_EXISTS,
    AuthenticationError,
    MasterKeyError,
    StorageError,
    UnsupportedVersionError,
    VaultAuthenticationError,
    VaultFormatError,
)
from masterkey.keyfile.service import create_keyfile
from masterkey.policy.model import PasswordPolicy
from masterkey.secrets import Passphrase
from masterkey.vault.crypto import derive_vault_key, encrypt_vault_content
from masterkey.vault.envelope import KdfProfile, VaultEnvelope
from masterkey.vault.service import VaultSession, generate_without_vault
from masterkey.vault.storage import VaultPaths
from tests.support import require_argon2
from tests.vault_harness import make_harness


def _create(harness) -> VaultSession:
    session = VaultSession.create(
        harness.paths,
        harness.keyfile,
        harness.passphrase,
    )
    session.add_profile("Example Mail", "alice@example.invalid", PasswordPolicy())
    return session


def _unlock(harness) -> VaultSession:
    return VaultSession.unlock(
        harness.paths,
        harness.keyfile,
        Passphrase.from_text("synthetic integration passphrase"),
    )


def test_create_close_reopen_and_unlock_round_trip() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _create(harness)
        vault_id = session.content.vault_id
        profile_id = session.content.profiles[0].profile_id
        session.lock()
        reopened = _unlock(harness)
        assert reopened.content.vault_id == vault_id
        assert reopened.content.profiles[0].profile_id == profile_id
        assert reopened.content.generation == 2
        reopened.lock()


def test_create_refuses_an_existing_vault() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _create(harness)
        session.lock()
        with pytest.raises(StorageError) as caught:
            VaultSession.create(
                harness.paths,
                harness.keyfile,
                Passphrase.from_text("synthetic integration passphrase"),
            )
        assert caught.value.code == CODE_VAULT_ALREADY_EXISTS
        assert harness.paths.vault_path.is_file()


def test_wrong_passphrase_and_wrong_keyfile_fail_generically() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        harness = make_harness(root)
        session = _create(harness)
        session.lock()

        wrong_passphrase = Passphrase.from_text("wrong synthetic passphrase")
        with pytest.raises(AuthenticationError):
            VaultSession.unlock(
                harness.paths,
                harness.keyfile,
                wrong_passphrase,
            )

        other_keyfile = create_keyfile(
            Passphrase.from_text("synthetic integration passphrase"), root / "other.keyfile"
        )
        with pytest.raises(MasterKeyError):
            VaultSession.unlock(
                harness.paths,
                other_keyfile,
                Passphrase.from_text("synthetic integration passphrase"),
            )
        assert "wrong synthetic passphrase" not in repr(harness.keyfile)


def _rewrite_envelope(harness, mutate) -> None:
    payload = json.loads(harness.paths.vault_path.read_text(encoding="utf-8"))
    mutate(payload)
    harness.paths.vault_path.write_text(
        json.dumps(payload, separators=(",", ":"), sort_keys=True),
        encoding="utf-8",
    )


def test_tampered_nonce_ciphertext_tag_and_aad_metadata_fail_authentication() -> None:
    require_argon2()
    mutations = [
        lambda payload: payload.__setitem__(
            "nonce",
            ("01" if payload["nonce"].startswith("00") else "00") + payload["nonce"][2:],
        ),
        lambda payload: payload.__setitem__(
            "ciphertext",
            ("AB" if payload["ciphertext"].startswith("AA") else "AA") + payload["ciphertext"][2:],
        ),
        lambda payload: payload.__setitem__(
            "tag", ("01" if payload["tag"].startswith("00") else "00") + payload["tag"][2:]
        ),
        lambda payload: payload.__setitem__("generation", payload["generation"] + 1),
        lambda payload: payload.__setitem__("vault_id", "ff" * 16),
    ]
    for mutate in mutations:
        with tempfile.TemporaryDirectory() as directory:
            harness = make_harness(Path(directory))
            session = _create(harness)
            session.lock()
            _rewrite_envelope(harness, mutate)
            with pytest.raises(VaultAuthenticationError):
                _unlock(harness)


def test_tampered_keyfile_and_kdf_metadata_fail_format_validation() -> None:
    require_argon2()
    mutations = [
        lambda payload: payload.__setitem__("keyfile_id", "00" * 32),
        lambda payload: payload["kdf"].__setitem__("time_cost", 4),
        lambda payload: payload["kdf"].__setitem__("memory_cost", 131072),
    ]
    for mutate in mutations:
        with tempfile.TemporaryDirectory() as directory:
            harness = make_harness(Path(directory))
            session = _create(harness)
            session.lock()
            _rewrite_envelope(harness, mutate)
            with pytest.raises(VaultFormatError):
                _unlock(harness)


def test_oversized_vault_is_rejected_before_decryption() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _create(harness)
        session.lock()
        with (
            patch("masterkey.vault.service.VAULT_MAX_FILE_BYTES", 16),
            pytest.raises(VaultFormatError),
        ):
            _unlock(harness)
        assert VAULT_MAX_FILE_BYTES >= 24 * 1024 * 1024


def test_unsupported_envelope_version_is_refused() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _create(harness)
        session.lock()
        _rewrite_envelope(
            harness,
            lambda payload: payload.__setitem__("envelope_version", 2),
        )
        with pytest.raises(UnsupportedVersionError):
            _unlock(harness)


def test_unsupported_content_version_is_refused() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _create(harness)
        content = session.content
        session.lock()

        k_vault = derive_vault_key(
            harness.keyfile, Passphrase.from_text("synthetic integration passphrase")
        )
        kdf = KdfProfile.from_keyfile(harness.keyfile)
        keyfile_id = hashlib.sha256(harness.keyfile.to_bytes()).digest()
        plaintext = json.dumps(
            {
                "content_version": 2,
                "vault_id": content.vault_id,
                "generation": content.generation,
                "backup_counter": content.backup_counter,
                "created_at": content.created_at,
                "updated_at": content.updated_at,
                "profiles": [],
                "preferences": {
                    "clipboard_clear_seconds": 30,
                    "lock_timeout_seconds": 300,
                    "reveal_timeout_seconds": 15,
                },
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode()
        temporary = VaultEnvelope(
            format="MKEYVAULT",
            envelope_version=1,
            cipher="AES-256-GCM",
            vault_id=bytes.fromhex(content.vault_id),
            generation=content.generation,
            keyfile_id=keyfile_id,
            kdf=kdf,
            nonce=b"\x00" * 12,
            ciphertext=b"",
            tag=b"\x00" * 16,
        )
        nonce, ciphertext, tag = encrypt_vault_content(
            k_vault, plaintext, temporary.associated_data()
        )
        forged = VaultEnvelope(
            format="MKEYVAULT",
            envelope_version=1,
            cipher="AES-256-GCM",
            vault_id=temporary.vault_id,
            generation=content.generation,
            keyfile_id=keyfile_id,
            kdf=kdf,
            nonce=nonce,
            ciphertext=ciphertext,
            tag=tag,
        )
        harness.paths.vault_path.write_bytes(forged.serialize())
        with pytest.raises(UnsupportedVersionError) as caught:
            _unlock(harness)
        assert caught.value.code == CODE_UNSUPPORTED_CONTENT_VERSION


def test_generation_remains_available_without_a_vault() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        paths = VaultPaths.from_environment(data_home=root / "data", state_home=root / "state")
        passphrase = Passphrase.from_text("synthetic integration passphrase")
        keyfile = create_keyfile(passphrase, root / "synthetic.keyfile")
        generated = generate_without_vault(
            keyfile,
            passphrase,
            "Example Mail",
            "alice@example.invalid",
            PasswordPolicy(),
        )
        assert 8 <= len(generated.value) <= 128
        assert not paths.vault_path.exists()
        with pytest.raises(StorageError) as caught:
            VaultSession.unlock(paths, keyfile, passphrase)
        assert caught.value.code == "VAULT_UNAVAILABLE"
