"""T030/T060: synthetic secret canaries across every vault and backup path."""

from __future__ import annotations

import tempfile
from datetime import UTC, datetime
from pathlib import Path

from masterkey.backup.keyfile_export import export_keyfile
from masterkey.backup.service import create_backup, restore_backup, verify_backup
from masterkey.errors import MasterKeyError
from masterkey.policy.model import PasswordPolicy
from masterkey.secrets import Passphrase
from masterkey.vault.content import serialize_content
from masterkey.vault.crypto import derive_backup_key, derive_vault_key
from masterkey.vault.migration import migrate_vault
from masterkey.vault.service import VaultSession
from tests.support import require_argon2
from tests.vault_harness import make_harness

DAY_1 = datetime(2026, 12, 1, 9, 0, 0, tzinfo=UTC)
DAY_2 = datetime(2026, 12, 2, 9, 0, 0, tzinfo=UTC)
DAY_3 = datetime(2026, 12, 3, 9, 0, 0, tzinfo=UTC)
DAY_4 = datetime(2026, 12, 4, 9, 0, 0, tzinfo=UTC)


def _artifact_bytes(harness) -> dict[str, bytes]:
    paths = harness.paths
    artifacts: dict[str, bytes] = {}
    candidates = [
        paths.vault_path,
        paths.prior_copy_path,
        paths.marker_path,
        paths.pre_restore_path,
        paths.lock_path,
    ]
    candidates.extend(paths.backup_dir.glob("*.mkbackup"))
    candidates.extend(paths.vault_path.parent.glob("vault.mkvault.pre-migration-v*"))
    for candidate in candidates:
        if candidate.is_file():
            artifacts[str(candidate)] = candidate.read_bytes()
    return artifacts


def _assert_absent(artifacts: dict[str, bytes], needles: dict[str, bytes]) -> None:
    for name, needle in needles.items():
        if not needle:
            continue
        for path, data in artifacts.items():
            assert needle not in data, f"{name} leaked into {path}"


def test_no_secret_appears_in_any_artifact() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        harness = make_harness(root)
        passphrase = harness.passphrase
        session = VaultSession.create(harness.paths, harness.keyfile, passphrase, now=DAY_1)
        profile = session.add_profile(
            "Example Mail", "alice@example.invalid", PasswordPolicy(), now=DAY_2
        )
        generated = session.generate(profile.profile_id)
        info = create_backup(session, now=DAY_2)
        verify_backup(info.path, harness.keyfile, passphrase)
        session.add_profile("Temporary Bank", "bob@example.invalid", PasswordPolicy(), now=DAY_3)
        restore_backup(session, info.path, confirmed=True, now=DAY_4)
        migrate_vault(harness.paths, harness.keyfile, passphrase, confirmed=True)
        exported = root / "exported.keyfile"
        export_keyfile(harness.keyfile, exported)

        plaintext = serialize_content(session.content)
        k_vault = derive_vault_key(harness.keyfile, passphrase)
        k_backup = derive_backup_key(harness.keyfile, passphrase)
        secrets = {
            "passphrase": passphrase._secret_bytes(),
            "key_material": harness.keyfile.key_material,
            "salt": harness.keyfile.salt,
            "verification_tag": harness.keyfile.verification_tag,
            "integrity_tag": harness.keyfile.integrity_tag,
            "k_vault": k_vault,
            "k_backup": k_backup,
            "content_plaintext": plaintext,
            "generated_password": generated.value.encode("ascii"),
        }
        artifacts = _artifact_bytes(harness)
        assert artifacts
        _assert_absent(artifacts, secrets)
        temporary = [
            path for path in root.rglob("*") if ".tmp." in path.name or path.suffix == ".tmp"
        ]
        assert temporary == []
        session.lock()


def test_error_messages_never_contain_secrets() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        harness = make_harness(root)
        session = VaultSession.create(harness.paths, harness.keyfile, harness.passphrase, now=DAY_1)
        profile = session.add_profile(
            "Example Mail", "alice@example.invalid", PasswordPolicy(), now=DAY_1
        )
        generated = session.generate(profile.profile_id)

        # Capture secrets while the passphrase is still open; lock() closes it next.
        identity = {
            "passphrase": harness.passphrase._secret_bytes(),
            "key_material": harness.keyfile.key_material,
            "k_vault": derive_vault_key(harness.keyfile, harness.passphrase),
            "password": generated.value.encode("ascii"),
        }
        session.lock()

        wrong = Passphrase.from_text("wrong synthetic passphrase")
        failures = []
        try:
            VaultSession.unlock(harness.paths, harness.keyfile, wrong)
        except MasterKeyError as exc:
            failures.append(exc)
        harness.paths.vault_path.write_bytes(b"not a vault")
        try:
            VaultSession.unlock(
                harness.paths,
                harness.keyfile,
                Passphrase.from_text("synthetic integration passphrase"),
            )
        except MasterKeyError as exc:
            failures.append(exc)
        assert failures
        for exc in failures:
            text = f"{exc!s} {exc!r} {getattr(exc, 'user_message', '')}".encode()
            for name, needle in identity.items():
                assert needle not in text, f"{name} leaked through an error"


def test_keyfile_itself_is_the_only_place_key_material_is_stored() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        harness = make_harness(root)
        session = VaultSession.create(harness.paths, harness.keyfile, harness.passphrase, now=DAY_1)
        session.lock()
        assert harness.keyfile_path.read_bytes() == harness.keyfile.to_bytes()
        for path, data in _artifact_bytes(harness).items():
            if path == str(harness.keyfile_path):
                continue
            assert harness.keyfile.to_bytes() not in data
            assert harness.keyfile.key_material not in data
