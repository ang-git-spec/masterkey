"""T040: synthetic secrets never appear in representations, errors, or files."""

from __future__ import annotations

import tempfile
from pathlib import Path

from masterkey import (
    AuthenticationError,
    KeyfileFormatError,
    Passphrase,
    PasswordPolicy,
    assess_passphrase,
)
from masterkey.generation.context import GenerationRequest
from masterkey.generation.generator import _generate_from_request
from masterkey.keyfile.format import parse_keyfile
from masterkey.policy.encoding import encode_policy
from tests.support import load_vector

PASSPHRASE = "canary synthetic passphrase 42"
GENERATED_K_GEN = bytes(range(32))


def _request() -> GenerationRequest:
    return GenerationRequest(
        k_gen=GENERATED_K_GEN,
        algorithm_version=1,
        service_canonical=b"canary service",
        account_canonical=b"canary account",
        policy_canonical=encode_policy(PasswordPolicy.default()),
    )


def test_passphrase_representations_and_warnings_are_redacted() -> None:
    passphrase = Passphrase.from_text(PASSPHRASE)
    warning = assess_passphrase(passphrase)
    assert PASSPHRASE not in repr(passphrase)
    assert PASSPHRASE not in str(passphrase)
    assert PASSPHRASE not in repr(warning)
    assert PASSPHRASE not in str(warning)


def test_keyfile_representation_redacts_material() -> None:
    raw = bytes.fromhex(load_vector("keyfile-001.json")["expected"]["keyfile_hex"])
    keyfile = parse_keyfile(raw)
    text = repr(keyfile)
    assert keyfile.salt.hex() not in text
    assert keyfile.key_material.hex() not in text
    assert keyfile.integrity_tag.hex() not in text


def test_request_and_password_representations_are_redacted() -> None:
    request = _request()
    password = _generate_from_request(request)
    assert "redacted" in repr(request)
    assert password.value not in repr(password)
    assert password.value not in str(password)


def test_error_messages_never_contain_secrets_or_offsets() -> None:
    error = AuthenticationError()
    assert PASSPHRASE not in str(error)
    assert "0x" not in str(error)
    assert not any(char.isdigit() for char in str(error).replace(" ", ""))

    format_error = KeyfileFormatError()
    assert "144" not in str(format_error)
    assert "offset" not in str(format_error).lower()


def test_generation_writes_no_files() -> None:
    with tempfile.TemporaryDirectory() as directory:
        before = set(Path(directory).iterdir())
        password = _generate_from_request(_request()).value
        after = set(Path(directory).iterdir())
        assert before == after
        assert not any(password in path.name for path in after)


def test_synthetic_secret_is_absent_from_application_and_documentation() -> None:
    password = _generate_from_request(_request()).value
    repo_root = Path(__file__).resolve().parents[2]
    roots = [repo_root / "src", repo_root / "docs", repo_root / "specs"]
    roots.extend(path for path in repo_root.glob("*.md") if path.is_file())
    for root in roots:
        paths = [root] if root.is_file() else list(root.rglob("*"))
        for path in paths:
            suffixes = {".py", ".md", ".json", ".txt", ".toml", ".yml"}
            if not path.is_file() or path.suffix not in suffixes:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            assert password not in text, path
            assert PASSPHRASE not in text, path
