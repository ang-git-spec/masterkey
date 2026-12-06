"""T051/T052: portability across directories and processes; version refusal."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from masterkey.errors import UnsupportedVersionError
from masterkey.generation.context import GenerationRequest
from masterkey.keyfile.format import parse_keyfile
from masterkey.keyfile.service import load_keyfile
from tests.support import (
    REPO_ROOT,
    load_vector,
    request_from_generation_vector,
    require_argon2,
    require_unicode_15,
)


def _vector_bytes() -> bytes:
    return bytes.fromhex(load_vector("keyfile-001.json")["expected"]["keyfile_hex"])


def test_keyfile_verifies_after_copy_and_rename() -> None:
    raw = _vector_bytes()
    with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
        original = Path(first) / "original.keyfile"
        original.write_bytes(raw)
        copied = Path(second) / "renamed-copy.keyfile"
        copied.write_bytes(original.read_bytes())
        assert load_keyfile(original).to_bytes() == load_keyfile(copied).to_bytes() == raw

        moved = Path(second) / "nested" / "moved.keyfile"
        moved.parent.mkdir()
        original.rename(moved)
        assert load_keyfile(moved).to_bytes() == raw


def test_fresh_process_regeneration_is_identical() -> None:
    vector = load_vector("generation-001.json")
    script = (
        "import json\n"
        "from pathlib import Path\n"
        "from masterkey.generation.context import GenerationRequest\n"
        "from masterkey.generation.generator import _generate_from_request\n"
        "vector = json.loads(Path('tests/vectors/v1/generation-001.json')"
        ".read_text(encoding='utf-8'))\n"
        "inputs = vector['inputs']\n"
        "expected = vector['expected']\n"
        "request = GenerationRequest(\n"
        "    k_gen=bytes.fromhex(inputs['k_gen_hex']),\n"
        "    algorithm_version=1,\n"
        "    service_canonical=bytes.fromhex(inputs['canonical_service_hex']),\n"
        "    account_canonical=bytes.fromhex(inputs['canonical_account_hex']),\n"
        "    policy_canonical=bytes.fromhex(expected['policy_canonical_hex']),\n"
        ")\n"
        "print(_generate_from_request(request).value)\n"
    )
    environment = dict(os.environ)
    environment["PYTHONPATH"] = os.pathsep.join(
        [str(REPO_ROOT / "src"), str(REPO_ROOT), environment.get("PYTHONPATH", "")]
    )
    outputs = []
    for _ in range(2):
        # Fixed argv, no shell, local interpreter only: no untrusted input is executed.
        completed = subprocess.run(  # noqa: S603
            [sys.executable, "-c", script],
            cwd=REPO_ROOT,
            env=environment,
            capture_output=True,
            text=True,
            check=True,
        )
        outputs.append(completed.stdout.strip())
    assert outputs[0] == outputs[1] == vector["expected"]["password"]


def test_unsupported_algorithm_version_is_refused() -> None:
    request = request_from_generation_vector(load_vector("generation-001.json"))
    with pytest.raises(UnsupportedVersionError):
        GenerationRequest(
            k_gen=request.k_gen,
            algorithm_version=2,
            service_canonical=request.service_canonical,
            account_canonical=request.account_canonical,
            policy_canonical=request.policy_canonical,
        )


def test_unsupported_keyfile_format_version_is_refused() -> None:
    raw = bytearray(_vector_bytes())
    raw[8:10] = (2).to_bytes(2, "big")
    with pytest.raises(UnsupportedVersionError):
        parse_keyfile(bytes(raw))


def test_end_to_end_portability() -> None:
    require_argon2()
    require_unicode_15()
    from masterkey import (
        Passphrase,
        PasswordPolicy,
        ServiceProfile,
        create_keyfile,
        generate_password,
    )

    profile = ServiceProfile(
        service="Example Mail",
        account="alice@example.invalid",
        policy=PasswordPolicy.default(),
    )
    passphrase = Passphrase.from_text("correct horse battery staple")
    with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
        keyfile_path = Path(first) / "synthetic.keyfile"
        keyfile = create_keyfile(passphrase, keyfile_path)
        first_password = generate_password(keyfile, passphrase, profile).value

        copied = Path(second) / "copied.keyfile"
        copied.write_bytes(keyfile_path.read_bytes())
        second_password = generate_password(load_keyfile(copied), passphrase, profile).value
        assert first_password == second_password
