"""T054: independent reproduction of every committed vector category."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

import masterkey
from masterkey.errors import KeyfileFormatError, KeyfileIntegrityError, UnsupportedVersionError
from masterkey.generation.generator import _generate_with_trace
from masterkey.generation.stream import stream_block
from masterkey.keyfile.format import compute_integrity_tag, compute_verification_tag, parse_keyfile
from masterkey.keyfile.service import load_keyfile, verify_keyfile
from masterkey.policy.encoding import encode_policy
from masterkey.secrets import Passphrase
from tests.support import (
    iter_vectors,
    load_vector,
    policy_from_dict,
    request_from_generation_vector,
    require_argon2,
    require_unicode_15,
    words_to_hex,
)
from tests.vectors.tools import reference_pwdgen as ref


def test_reference_generator_reproduces_generation_vectors() -> None:
    for vector in iter_vectors("generation-"):
        inputs = vector["inputs"]
        result = ref.generate(
            bytes.fromhex(inputs["k_gen_hex"]),
            bytes.fromhex(inputs["canonical_service_hex"]),
            bytes.fromhex(inputs["canonical_account_hex"]),
            inputs["policy"],
        )
        for key, value in vector["expected"].items():
            assert result[key] == value, (vector["vector_id"], key)


def test_implementation_reproduces_generation_vectors() -> None:
    for vector in iter_vectors("generation-"):
        trace = _generate_with_trace(request_from_generation_vector(vector))
        assert trace.password == vector["expected"]["password"]
        assert trace.pre_shuffle == vector["expected"]["pre_shuffle"]
        assert words_to_hex(trace.fill_words) == vector["expected"]["fill_words_hex"]
        assert words_to_hex(trace.shuffle_words) == vector["expected"]["shuffle_words_hex"]


def test_implementation_reproduces_stream_vectors() -> None:
    for vector in iter_vectors("stream-"):
        inputs = vector["inputs"]
        block = stream_block(
            bytes.fromhex(inputs["k_gen_hex"]),
            bytes.fromhex(inputs["ctx_hex"]),
            inputs["phase"],
            inputs["counter"],
        )
        assert block.hex() == vector["expected"]["block_hex"]


def test_implementation_reproduces_policy_vectors() -> None:
    for vector in iter_vectors("policy-0"):
        policy = policy_from_dict(vector["inputs"]["policy"])
        assert encode_policy(policy).hex() == vector["expected"]["policy_canonical_hex"]


def test_reference_and_implementation_reproduce_the_keyfile_vector() -> None:
    vector = load_vector("keyfile-001.json")
    inputs = vector["inputs"]
    params = inputs["kdf_parameters"]
    reference = ref.build_keyfile(
        inputs["passphrase"],
        bytes.fromhex(inputs["salt_hex"]),
        bytes.fromhex(inputs["key_material_hex"]),
        {
            "time_cost": params["time_cost"],
            "memory_cost": params["memory_cost"],
            "parallelism": params["parallelism"],
        },
    )
    assert reference.hex() == vector["expected"]["keyfile_hex"]

    raw = bytes.fromhex(vector["expected"]["keyfile_hex"])
    salt = bytes.fromhex(inputs["salt_hex"])
    key_material = bytes.fromhex(inputs["key_material_hex"])
    k_pw = bytes.fromhex(vector["expected"]["k_pw_hex"])
    verification = compute_verification_tag(k_pw, key_material, salt, raw[:80])
    body = raw[:80] + verification
    integrity = compute_integrity_tag(key_material, salt, body)
    assert verification.hex() == vector["expected"]["verification_tag_hex"]
    assert integrity.hex() == vector["expected"]["integrity_tag_hex"]
    assert parse_keyfile(body + integrity).to_bytes() == raw


def test_verification_vectors() -> None:
    require_argon2()
    for vector in iter_vectors("verification-"):
        keyfile = parse_keyfile(bytes.fromhex(vector["inputs"]["keyfile_hex"]))
        result = verify_keyfile(keyfile, Passphrase.from_text(vector["inputs"]["passphrase"]))
        assert result.ok is vector["expected"]["ok"]


def test_negative_vectors() -> None:
    for vector in iter_vectors("negative-"):
        raw = bytes.fromhex(vector["inputs"]["keyfile_hex"])
        expected = vector["expected"]["error_code"]
        if expected == "KEYFILE_INTEGRITY":
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "corrupted.keyfile"
                path.write_bytes(raw)
                with pytest.raises(KeyfileIntegrityError):
                    load_keyfile(path)
            continue
        with pytest.raises((KeyfileFormatError, UnsupportedVersionError)) as caught:
            parse_keyfile(raw)
        assert caught.value.code == expected


def test_canonicalization_vectors_against_the_implementation() -> None:
    require_unicode_15()
    from masterkey.identity.canonicalize import canonicalize_account, canonicalize_service

    for vector in iter_vectors("canonicalization-0"):
        inputs = vector["inputs"]
        expected = vector["expected"]
        assert canonicalize_service(inputs["service"]).hex() == expected["canonical_service_hex"]
        assert canonicalize_account(inputs["account"]).hex() == expected["canonical_account_hex"]


def test_reference_reproduces_canonicalization_vectors() -> None:
    for vector in iter_vectors("canonicalization-0"):
        inputs = vector["inputs"]
        expected = vector["expected"]
        assert ref.idnorm(inputs["service"], 256).hex() == expected["canonical_service_hex"]
        assert ref.idnorm(inputs["account"], 320).hex() == expected["canonical_account_hex"]


def test_seam_is_not_importable_from_the_package() -> None:
    assert not hasattr(masterkey, "_generate_from_request")
