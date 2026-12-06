"""T059: verify Feature 002 vault/backup vectors against both implementations."""

from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path
from typing import Any

import pytest
import reference_vault as ref

import tests.support  # noqa: F401  (adds tests/vectors/tools to sys.path)
from masterkey.errors import (
    BackupAuthenticationError,
    RollbackWarning,
    UnsupportedVersionError,
    VaultAuthenticationError,
)
from masterkey.vault.aad import build_backup_aad, build_vault_aad
from masterkey.vault.content import content_to_dict, parse_content, serialize_content
from masterkey.vault.crypto import (
    clear_nonce_ledger,
    decrypt_backup_content,
    decrypt_vault_content,
)
from masterkey.vault.marker import RollbackMarker, marker_relation, require_marker_confirmation
from masterkey.vault.migration import plan_migration

VECTOR_ROOT = Path(__file__).resolve().parents[1] / "vectors" / "v1"
VAULT_DIR = VECTOR_ROOT / "vault"
BACKUP_DIR = VECTOR_ROOT / "backup"


def setup_function() -> None:
    clear_nonce_ledger()


def _load_manifest(directory: Path) -> dict[str, Any]:
    return json.loads((directory / "manifest.json").read_text(encoding="utf-8"))


def _load(directory: Path, name: str) -> dict[str, Any]:
    return json.loads((directory / name).read_text(encoding="utf-8"))


def _vectors(directory: Path) -> list[dict[str, Any]]:
    manifest = _load_manifest(directory)
    return [_load(directory, entry["file"]) for entry in manifest["vectors"]]


def test_feature_manifests_are_digest_verified_unique_and_approved() -> None:
    for directory in (VAULT_DIR, BACKUP_DIR):
        manifest = _load_manifest(directory)
        entries = manifest["vectors"]
        ids = [entry["vector_id"] for entry in entries]
        assert len(ids) == len(set(ids))
        for entry in entries:
            assert entry["status"] == "approved"
            data = (directory / entry["file"]).read_bytes()
            assert hashlib.sha256(data).hexdigest() == entry["sha256"]
            vector = json.loads(data)
            assert vector["vector_id"] == entry["vector_id"]
            assert vector["vector_kind"] == entry["vector_kind"]
            assert vector["vector_format_version"] == 1
            assert vector["status"] == "approved"
            assert vector["provenance"]


def test_top_level_manifest_references_feature_manifests() -> None:
    top = json.loads((VECTOR_ROOT / "manifest.json").read_text(encoding="utf-8"))
    referenced = top["feature_manifests"]
    assert {item["file"] for item in referenced} == {"vault/manifest.json", "backup/manifest.json"}
    for item in referenced:
        data = (VECTOR_ROOT / item["file"]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == item["sha256"]


def test_vault_and_backup_aad_vectors_reproduce_exactly() -> None:
    for vector in _vectors(VAULT_DIR):
        if vector["vector_kind"] != "vault-aad":
            continue
        inputs = vector["inputs"]
        kdf = inputs["kdf"]
        expected = ref.build_vault_aad(
            inputs["envelope_version"],
            inputs["vault_id"],
            inputs["generation"],
            inputs["keyfile_id"],
            kdf["id"],
            kdf["version"],
            kdf["time_cost"],
            kdf["memory_cost"],
            kdf["parallelism"],
        )
        assert expected.hex() == vector["expected"]["aad_hex"]
        assert len(expected) == vector["expected"]["aad_size"] == 91
        assert (
            build_vault_aad(
                inputs["envelope_version"],
                bytes.fromhex(inputs["vault_id"]),
                inputs["generation"],
                bytes.fromhex(inputs["keyfile_id"]),
                kdf["id"],
                kdf["version"],
                kdf["time_cost"],
                kdf["memory_cost"],
                kdf["parallelism"],
            )
            == expected
        )

    for vector in _vectors(BACKUP_DIR):
        if vector["vector_kind"] != "backup-aad":
            continue
        inputs = vector["inputs"]
        kdf = inputs["kdf"]
        expected = ref.build_backup_aad(
            inputs["envelope_version"],
            inputs["backup_id"],
            inputs["created_unix"],
            inputs["source_vault_id"],
            inputs["source_generation"],
            inputs["keyfile_id"],
            kdf["id"],
            kdf["version"],
            kdf["time_cost"],
            kdf["memory_cost"],
            kdf["parallelism"],
        )
        assert expected.hex() == vector["expected"]["aad_hex"]
        assert len(expected) == vector["expected"]["aad_size"] == 116
        assert (
            build_backup_aad(
                inputs["envelope_version"],
                bytes.fromhex(inputs["backup_id"]),
                inputs["created_unix"],
                bytes.fromhex(inputs["source_vault_id"]),
                inputs["source_generation"],
                bytes.fromhex(inputs["keyfile_id"]),
                kdf["id"],
                kdf["version"],
                kdf["time_cost"],
                kdf["memory_cost"],
                kdf["parallelism"],
            )
            == expected
        )


def test_vault_and_backup_aead_vectors_reproduce_exactly() -> None:
    for directory in (VAULT_DIR, BACKUP_DIR):
        for vector in _vectors(directory):
            if vector["vector_kind"] not in {"vault-aead", "backup-aead"}:
                continue
            inputs = vector["inputs"]
            key = bytes.fromhex(inputs.get("k_vault_hex") or inputs["k_backup_hex"])
            nonce = bytes.fromhex(inputs["nonce_hex"])
            aad = bytes.fromhex(inputs["aad_hex"])
            plaintext = bytes.fromhex(inputs["plaintext_hex"])
            ciphertext, tag = ref.encrypt_aes_gcm(key, nonce, aad, plaintext)
            assert (
                __import__("base64").b64encode(ciphertext).decode()
                == vector["expected"]["ciphertext_b64"]
            )
            assert tag.hex() == vector["expected"]["tag_hex"]
            assert ref.decrypt_aes_gcm(key, nonce, aad, ciphertext, tag) == plaintext
            decrypt = (
                decrypt_vault_content
                if vector["vector_kind"] == "vault-aead"
                else decrypt_backup_content
            )
            assert decrypt(key, aad, nonce, ciphertext, tag) == plaintext


def test_vault_and_backup_envelope_vectors_reproduce_exactly() -> None:
    for vector in _vectors(VAULT_DIR):
        if vector["vector_kind"] != "vault-envelope":
            continue
        expected = vector["expected"]["envelope_json"]
        envelope = ref.make_vault_envelope(
            key=bytes.fromhex(vector["inputs"]["k_vault_hex"]),
            nonce=bytes.fromhex(vector["inputs"]["nonce_hex"]),
            vault_id=bytes.fromhex(expected["vault_id"]),
            generation=expected["generation"],
            keyfile_id=bytes.fromhex(expected["keyfile_id"]),
            kdf_id=expected["kdf"]["id"],
            kdf_version=expected["kdf"]["version"],
            time_cost=expected["kdf"]["time_cost"],
            memory_cost=expected["kdf"]["memory_cost"],
            parallelism=expected["kdf"]["parallelism"],
            content=json.loads(bytes.fromhex(vector["inputs"]["plaintext_hex"])),
        )
        assert envelope == expected
        assert ref.serialize_strict(envelope).decode() == json.dumps(
            expected, ensure_ascii=False, separators=(",", ":"), sort_keys=True
        )

    for vector in _vectors(BACKUP_DIR):
        if vector["vector_kind"] != "backup-envelope":
            continue
        expected = vector["expected"]["envelope_json"]
        envelope = ref.make_backup_envelope(
            key=bytes.fromhex(vector["inputs"]["k_backup_hex"]),
            nonce=bytes.fromhex(vector["inputs"]["nonce_hex"]),
            backup_id=bytes.fromhex(expected["backup_id"]),
            created_unix=expected["created_unix"],
            source_vault_id=bytes.fromhex(expected["source"]["vault_id"]),
            source_generation=expected["source"]["generation"],
            keyfile_id=bytes.fromhex(expected["keyfile_id"]),
            kdf_id=expected["kdf"]["id"],
            kdf_version=expected["kdf"]["version"],
            time_cost=expected["kdf"]["time_cost"],
            memory_cost=expected["kdf"]["memory_cost"],
            parallelism=expected["kdf"]["parallelism"],
            content=json.loads(bytes.fromhex(vector["inputs"]["plaintext_hex"])),
        )
        assert envelope == expected


def test_vault_tamper_and_swap_vectors_fail_authentication() -> None:
    key = ref.derive_placeholder_key(b"vault")
    for vector in _vectors(VAULT_DIR):
        if vector["vector_kind"] == "vault-tamper":
            for mutation in vector["mutations"]:
                envelope = dict(vector["envelope_json"])
                envelope[mutation["field"]] = mutation["new_value"]
                _vault_decrypt_expect_failure(key, envelope)
        elif vector["vector_kind"] == "vault-swap":
            first = vector["envelope_a"]
            second = vector["envelope_b"]
            for swap in vector["swaps"]:
                envelope = dict(first)
                envelope[swap["take"]] = second[swap["take"]]
                _vault_decrypt_expect_failure(key, envelope)


def _vault_decrypt_expect_failure(key: bytes, envelope: dict[str, Any]) -> None:
    aad = ref.build_vault_aad(
        envelope["envelope_version"],
        envelope["vault_id"],
        envelope["generation"],
        envelope["keyfile_id"],
        envelope["kdf"]["id"],
        envelope["kdf"]["version"],
        envelope["kdf"]["time_cost"],
        envelope["kdf"]["memory_cost"],
        envelope["kdf"]["parallelism"],
    )
    with pytest.raises(VaultAuthenticationError):
        decrypt_vault_content(
            key,
            aad,
            bytes.fromhex(envelope["nonce"]),
            __import__("base64").b64decode(envelope["ciphertext"]),
            bytes.fromhex(envelope["tag"]),
        )


def test_backup_tamper_and_swap_vectors_fail_authentication() -> None:
    key = ref.derive_placeholder_key(b"backup")
    for vector in _vectors(BACKUP_DIR):
        if vector["vector_kind"] == "backup-tamper":
            for mutation in vector["mutations"]:
                envelope = dict(vector["envelope_json"])
                envelope[mutation["field"]] = mutation["new_value"]
                _backup_decrypt_expect_failure(key, envelope)
        elif vector["vector_kind"] == "backup-swap":
            first = vector["envelope_a"]
            second = vector["envelope_b"]
            for swap in vector["swaps"]:
                envelope = dict(first)
                envelope[swap["take"]] = second[swap["take"]]
                _backup_decrypt_expect_failure(key, envelope)


def _backup_decrypt_expect_failure(key: bytes, envelope: dict[str, Any]) -> None:
    aad = ref.build_backup_aad(
        envelope["envelope_version"],
        envelope["backup_id"],
        envelope["created_unix"],
        envelope["source"]["vault_id"],
        envelope["source"]["generation"],
        envelope["keyfile_id"],
        envelope["kdf"]["id"],
        envelope["kdf"]["version"],
        envelope["kdf"]["time_cost"],
        envelope["kdf"]["memory_cost"],
        envelope["kdf"]["parallelism"],
    )
    with pytest.raises(BackupAuthenticationError):
        decrypt_backup_content(
            key,
            aad,
            bytes.fromhex(envelope["nonce"]),
            __import__("base64").b64decode(envelope["ciphertext"]),
            bytes.fromhex(envelope["tag"]),
        )


def test_marker_vectors_match_implementation_relations() -> None:
    for vector in _vectors(VAULT_DIR):
        if vector["vector_kind"] != "vault-marker":
            continue
        marker = RollbackMarker(**vector["marker"])
        for case in vector["cases"]:
            if case["vault_id"] is None:
                relation = marker_relation(
                    None,
                    vault_id=case["vault_id"] or vector["marker"]["vault_id"],
                    generation=case["generation"],
                )
                assert relation == "missing"
                continue
            relation = marker_relation(
                marker,
                vault_id=case["vault_id"],
                generation=case["generation"],
            )
            assert relation == case["expected"]
            if case["expected"] == "older":
                with pytest.raises(RollbackWarning):
                    require_marker_confirmation(
                        marker,
                        vault_id=case["vault_id"],
                        generation=case["generation"],
                        confirmed=False,
                    )


def test_migration_vectors_match_implementation_planning() -> None:
    for vector in _vectors(VAULT_DIR):
        if vector["vector_kind"] != "vault-migration":
            continue
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "artifact"
            for case in vector["cases"]:
                path.write_text(
                    json.dumps({"envelope_version": case["envelope_version"]}),
                    encoding="utf-8",
                )
                if case["expected"] == "accepted":
                    plan = plan_migration(path, artifact_kind=case["artifact_kind"])
                    assert plan.from_version == case["envelope_version"]
                else:
                    with pytest.raises(UnsupportedVersionError):
                        plan_migration(path, artifact_kind=case["artifact_kind"])


def test_content_vectors_parse_and_serialize_canonically() -> None:
    for vector in _vectors(VAULT_DIR):
        if vector["vector_kind"] != "vault-content":
            continue
        raw = bytes.fromhex(vector["serialized_hex"])
        assert ref.serialize_strict(vector["content"]) == raw
        parsed = parse_content(raw)
        assert content_to_dict(parsed) == vector["content"]
        assert serialize_content(parsed) == raw
        assert len(raw) == vector["expected"]["serialized_size"]
