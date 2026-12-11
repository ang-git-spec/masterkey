"""Checksum and detached-signature tests for ``scripts/release-sign.sh``."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.support import REPO_ROOT

SCRIPT = REPO_ROOT / "scripts" / "release-sign.sh"
BASH = shutil.which("bash")
GPG = shutil.which("gpg")
GPCONF = shutil.which("gpgconf")

pytestmark = pytest.mark.skipif(
    BASH is None or GPG is None or GPCONF is None,
    reason="bash, GnuPG, and gpgconf are required for release-signing tests",
)


def _run(
    arguments: list[str],
    *,
    environment: dict[str, str],
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    assert BASH is not None
    completed = subprocess.run(  # noqa: S603
        [BASH, str(SCRIPT), *arguments],
        cwd=REPO_ROOT,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )
    if check:
        assert completed.returncode == 0, completed.stderr
    return completed


def _gpg(
    environment: dict[str, str],
    *arguments: str,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    assert GPG is not None
    completed = subprocess.run(  # noqa: S603
        [GPG, *arguments],
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )
    if check:
        assert completed.returncode == 0, completed.stderr
    return completed


def _generate_key(
    environment: dict[str, str],
    user_id: str,
    passphrase: str | None = None,
) -> str:
    _gpg(
        environment,
        "--batch",
        "--pinentry-mode",
        "loopback",
        "--passphrase",
        passphrase or "",
        "--quick-generate-key",
        user_id,
        "ed25519",
        "sign",
        "0",
    )
    listing = _gpg(environment, "--batch", "--with-colons", "--list-secret-keys").stdout
    for line in listing.splitlines():
        if line.startswith("fpr:"):
            return line.split(":")[9]
    raise RuntimeError("gpg did not report a key fingerprint")


def _make_artifacts(tmp_path: Path) -> Path:
    directory = tmp_path / "artifacts"
    directory.mkdir()
    (directory / "b.whl").write_bytes(b"wheel-bytes")
    (directory / "a.deb").write_bytes(b"deb-bytes")
    (directory / "c.tar.gz").write_bytes(b"sdist-bytes")
    (directory / "notes.txt").write_text("ignored", encoding="utf-8")
    return directory


@pytest.fixture
def gnupg(tmp_path: Path) -> Iterator[tuple[Path, dict[str, str]]]:
    home = tmp_path / "gnupg"
    home.mkdir(mode=0o700)
    environment = dict(os.environ, GNUPGHOME=str(home))
    for name in (
        "MASTERKEY_GPG_PASSPHRASE",
        "MASTERKEY_GPG_PASSPHRASE_ENV",
        "MASTERKEY_GPG_KEY_ID",
        "MASTERKEY_GPG_FINGERPRINT",
    ):
        environment.pop(name, None)
    yield home, environment
    assert GPCONF is not None
    subprocess.run(  # noqa: S603
        [GPCONF, "--homedir", str(home), "--kill", "all"],
        env=environment,
        capture_output=True,
        check=False,
    )
    shutil.rmtree(home, ignore_errors=True)


def test_checksum_generation_is_sorted_and_artifact_scoped(
    tmp_path: Path, gnupg: tuple[Path, dict[str, str]]
) -> None:
    _, environment = gnupg
    directory = _make_artifacts(tmp_path)

    _run(["--dir", str(directory)], environment=environment)

    lines = (directory / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    assert [line.split()[1] for line in lines] == ["./a.deb", "./b.whl", "./c.tar.gz"]
    for line in lines:
        digest, name = line.split()
        payload = (directory / name.removeprefix("./")).read_bytes()
        assert digest == hashlib.sha256(payload).hexdigest()
    assert not (directory / "SHA256SUMS.asc").exists()


def test_empty_artifact_directory_is_refused(
    tmp_path: Path, gnupg: tuple[Path, dict[str, str]]
) -> None:
    _, environment = gnupg
    empty = tmp_path / "empty"
    empty.mkdir()

    completed = _run(["--dir", str(empty)], environment=environment, check=False)

    assert completed.returncode != 0
    assert "no release artifacts" in completed.stderr


def test_detached_signature_and_artifact_verification(
    tmp_path: Path, gnupg: tuple[Path, dict[str, str]]
) -> None:
    home, environment = gnupg
    fingerprint = _generate_key(environment, "MasterKey Signing <signing@example.invalid>")
    directory = _make_artifacts(tmp_path)
    common = [
        "--dir",
        str(directory),
        "--gpg-home",
        str(home),
        "--fingerprint",
        fingerprint,
    ]

    _run([*common, "--sign", "--key", fingerprint], environment=environment)

    signature = directory / "SHA256SUMS.asc"
    assert signature.read_text(encoding="utf-8").startswith("-----BEGIN PGP SIGNATURE-----")
    _gpg(environment, "--batch", "--verify", str(signature), str(directory / "SHA256SUMS"))

    verified = _run([*common, "--verify"], environment=environment)
    assert fingerprint in verified.stdout

    (directory / "a.deb").write_bytes(b"tampered")
    checksum_failure = _run([*common, "--verify"], environment=environment, check=False)
    assert checksum_failure.returncode != 0
    assert "checksum verification failed" in checksum_failure.stderr

    (directory / "a.deb").write_bytes(b"deb-bytes")
    sums = directory / "SHA256SUMS"
    sums.write_text(sums.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    signature_failure = _run([*common, "--verify"], environment=environment, check=False)
    assert signature_failure.returncode != 0
    assert "signature verification failed" in signature_failure.stderr


def test_unexpected_signing_fingerprint_is_refused(
    tmp_path: Path, gnupg: tuple[Path, dict[str, str]]
) -> None:
    home, environment = gnupg
    fingerprint = _generate_key(environment, "MasterKey Signing <mismatch@example.invalid>")
    directory = _make_artifacts(tmp_path)
    _run(
        ["--dir", str(directory), "--sign", "--gpg-home", str(home), "--key", fingerprint],
        environment=environment,
    )

    completed = _run(
        [
            "--dir",
            str(directory),
            "--verify",
            "--gpg-home",
            str(home),
            "--fingerprint",
            "0" * 40,
        ],
        environment=environment,
        check=False,
    )

    assert completed.returncode != 0
    assert "does not match expected" in completed.stderr


def test_protected_key_signs_with_passphrase_environment(
    tmp_path: Path, gnupg: tuple[Path, dict[str, str]]
) -> None:
    home, environment = gnupg
    passphrase = "release-test-passphrase"
    fingerprint = _generate_key(
        environment,
        "MasterKey Protected Signing <protected@example.invalid>",
        passphrase,
    )
    assert GPCONF is not None
    subprocess.run(  # noqa: S603
        [GPCONF, "--homedir", str(home), "--kill", "gpg-agent"],
        env=environment,
        capture_output=True,
        check=False,
    )
    directory = _make_artifacts(tmp_path)
    signing_environment = dict(environment, MASTERKEY_GPG_PASSPHRASE=passphrase)
    common = [
        "--dir",
        str(directory),
        "--gpg-home",
        str(home),
        "--fingerprint",
        fingerprint,
    ]

    _run([*common, "--sign", "--key", fingerprint], environment=signing_environment)

    assert (directory / "SHA256SUMS.asc").is_file()
    _run([*common, "--verify"], environment=signing_environment)
