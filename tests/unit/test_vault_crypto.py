"""T009: AEAD helpers, key separation, nonce handling, and fail-closed decryption."""

from __future__ import annotations

import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from masterkey.constants import AEAD_KEY_SIZE, AEAD_NONCE_SIZE, AEAD_TAG_SIZE
from masterkey.errors import (
    BackupAuthenticationError,
    NonceError,
    VaultAuthenticationError,
)
from masterkey.keyfile.service import create_keyfile, derive_generation_key
from masterkey.secrets import Passphrase
from masterkey.vault.crypto import (
    clear_nonce_ledger,
    decrypt_backup_content,
    decrypt_vault_content,
    derive_backup_key,
    derive_vault_key,
    encrypt_backup_content,
    encrypt_vault_content,
)

KEY = bytes.fromhex("00" * 31 + "01")
OTHER_KEY = bytes.fromhex("00" * 31 + "02")
AAD = b"MasterKey/v1/vault-aad" + b"\x00" * 69
PLAINTEXT = b'{"content_version":1,"vault_id":"synthetic"}'
PASSPHRASE = "correct horse battery staple"


def setup_function() -> None:
    clear_nonce_ledger()


def test_vault_and_backup_round_trips() -> None:
    nonce, ciphertext, tag = encrypt_vault_content(KEY, PLAINTEXT, AAD)
    assert len(nonce) == AEAD_NONCE_SIZE
    assert len(tag) == AEAD_TAG_SIZE
    assert ciphertext != PLAINTEXT
    assert decrypt_vault_content(KEY, AAD, nonce, ciphertext, tag) == PLAINTEXT

    backup_nonce, backup_ciphertext, backup_tag = encrypt_backup_content(KEY, PLAINTEXT, AAD)
    assert decrypt_backup_content(KEY, AAD, backup_nonce, backup_ciphertext, backup_tag) == (
        PLAINTEXT
    )


def test_fresh_random_nonces_are_used_for_each_encryption() -> None:
    first = encrypt_vault_content(KEY, PLAINTEXT, AAD)
    second = encrypt_vault_content(KEY, PLAINTEXT, AAD)
    assert first[0] != second[0]
    assert len(first[0]) == len(second[0]) == 12


def test_provided_nonce_is_used_for_known_answer_vectors() -> None:
    nonce = bytes(range(12))
    _, ciphertext, tag = encrypt_vault_content(KEY, PLAINTEXT, AAD, nonce=nonce)
    assert decrypt_vault_content(KEY, AAD, nonce, ciphertext, tag) == PLAINTEXT


def test_wrong_key_aad_and_tampering_fail_generically() -> None:
    nonce, ciphertext, tag = encrypt_vault_content(KEY, PLAINTEXT, AAD)
    tampered_ciphertext = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    tampered_tag = bytes([tag[0] ^ 1]) + tag[1:]
    cases = [
        (OTHER_KEY, AAD, nonce, ciphertext, tag),
        (KEY, AAD + b"\x00", nonce, ciphertext, tag),
        (KEY, AAD, nonce, tampered_ciphertext, tag),
        (KEY, AAD, nonce, ciphertext, tampered_tag),
        (KEY, AAD, nonce, ciphertext, tag[:15]),
    ]
    for key, aad, selected_nonce, selected_ciphertext, selected_tag in cases:
        with pytest.raises(VaultAuthenticationError) as caught:
            decrypt_vault_content(
                key,
                aad,
                selected_nonce,
                selected_ciphertext,
                selected_tag,
            )
        assert caught.value.user_message == (
            "The vault could not be opened. The passphrase, keyfile, or vault is incorrect."
        )


def test_backup_decryption_uses_backup_error_type() -> None:
    nonce, ciphertext, tag = encrypt_backup_content(KEY, PLAINTEXT, AAD)
    with pytest.raises(BackupAuthenticationError):
        decrypt_backup_content(OTHER_KEY, AAD, nonce, ciphertext, tag)


def test_nonce_source_failure_aborts_encryption() -> None:
    with (
        patch("masterkey.vault.crypto.secrets.token_bytes", side_effect=OSError("no rng")),
        pytest.raises(NonceError),
    ):
        encrypt_vault_content(KEY, PLAINTEXT, AAD)


def test_duplicate_nonce_detection_aborts_before_returning_ciphertext() -> None:
    nonce = bytes(range(12))
    encrypt_vault_content(KEY, PLAINTEXT, AAD, nonce=nonce)
    with (
        patch("masterkey.vault.crypto.secrets.token_bytes", return_value=nonce),
        pytest.raises(NonceError),
    ):
        encrypt_backup_content(KEY, PLAINTEXT, AAD)


def test_key_and_nonce_shapes_are_validated() -> None:
    with pytest.raises(ValueError):
        encrypt_vault_content(b"\x00" * 31, PLAINTEXT, AAD)
    with pytest.raises(TypeError):
        encrypt_vault_content(bytearray(32), PLAINTEXT, AAD)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        encrypt_vault_content(KEY, PLAINTEXT, AAD, nonce=b"\x00" * 11)
    with pytest.raises(TypeError):
        encrypt_vault_content(KEY, "text", AAD)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        encrypt_vault_content(KEY, PLAINTEXT, "aad")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        decrypt_vault_content(b"\x00" * 31, AAD, b"\x00" * 12, b"", b"\x00" * 16)
    with pytest.raises(ValueError):
        decrypt_vault_content(KEY, AAD, b"\x00" * 11, b"", b"\x00" * 16)
    with pytest.raises(TypeError):
        decrypt_vault_content(KEY, AAD, b"\x00" * 12, b"", "tag")  # type: ignore[arg-type]


def test_empty_plaintext_round_trips() -> None:
    nonce, ciphertext, tag = encrypt_vault_content(KEY, b"", AAD)
    assert ciphertext == b""
    assert decrypt_vault_content(KEY, AAD, nonce, ciphertext, tag) == b""


def test_derived_keys_are_32_bytes_and_distinct() -> None:
    try:
        import argon2  # noqa: F401
    except ImportError:
        pytest.skip("argon2-cffi is not installed in this environment")
    with tempfile.TemporaryDirectory() as directory:
        passphrase = Passphrase.from_text(PASSPHRASE)
        keyfile = create_keyfile(passphrase, Path(directory) / "synthetic.keyfile")
        k_vault = derive_vault_key(keyfile, passphrase)
        k_backup = derive_backup_key(keyfile, passphrase)
        k_gen = derive_generation_key(keyfile, passphrase)
        assert len(k_vault) == AEAD_KEY_SIZE
        assert len(k_backup) == AEAD_KEY_SIZE
        assert len(k_gen) == AEAD_KEY_SIZE
        assert len({k_vault, k_backup, k_gen}) == 3
