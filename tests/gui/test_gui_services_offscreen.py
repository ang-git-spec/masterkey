"""Offscreen GUI service/controller coverage with real local artifacts.

These tests use temporary XDG directories and synthetic keyfiles/vaults only. No
network, cloud, telemetry, or secret persistence is involved.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QFileDialog

from masterkey import Passphrase, create_keyfile
from masterkey.errors import MasterKeyError, StorageError
from masterkey.gui.controllers.auth_controller import AuthController
from masterkey.gui.controllers.backup_controller import BackupController
from masterkey.gui.controllers.keyfile_controller import KeyfileController
from masterkey.gui.formatting import format_timestamp, safe_error_message
from masterkey.gui.security import clear_line_edit, clear_sensitive_ui
from masterkey.gui.services import (
    auth_service,
    backup_service,
    clipboard_service,
    settings_service,
    vault_service,
)
from masterkey.gui.state import AppState
from masterkey.gui.views.backup_view import BackupView
from masterkey.gui.views.keyfile_view import KeyfileView
from masterkey.gui.views.placeholders import PlaceholderView
from masterkey.keyfile.format import Keyfile
from masterkey.keyfile.service import VerificationResult
from masterkey.policy.model import PasswordPolicy
from masterkey.vault.storage import VaultPaths
from tests.support import require_argon2, require_unicode_15

PASSPHRASE = "synthetic GUI passphrase 123"


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    return app


@pytest.fixture
def isolated_xdg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    return tmp_path


def _make_keyfile(directory: Path) -> tuple[Path, Keyfile, Passphrase]:
    require_argon2()
    require_unicode_15()
    passphrase = Passphrase.from_text(PASSPHRASE)
    path = directory / "synthetic.keyfile"
    keyfile = create_keyfile(passphrase, path)
    return path, keyfile, passphrase


def test_auth_service_maps_verification_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    keyfile = object()
    passphrase = object()
    errors = {
        "authentication": (
            "Authentication failed. The passphrase, keyfile, or both are incorrect."
        ),
        "keyfile_integrity": (
            "Keyfile integrity check failed. The keyfile is corrupted or tampered."
        ),
        "keyfile_format": "Keyfile format is invalid.",
        "unsupported_version": "Keyfile version is not supported.",
        "other": "Authentication failed.",
    }
    for error, expected in errors.items():
        monkeypatch.setattr(
            auth_service,
            "verify_keyfile",
            lambda _k, _p, _e=error: VerificationResult(ok=False, error=_e),
        )
        result = auth_service.verify(keyfile, passphrase)  # type: ignore[arg-type]
        assert result.ok is False
        assert result.message == expected
        assert result.keyfile is None


def test_auth_service_success_result(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        auth_service,
        "verify_keyfile",
        lambda _k, _p: VerificationResult(ok=True, error="none"),
    )
    result = auth_service.verify(object(), object())  # type: ignore[arg-type]
    assert result.ok is True
    assert result.message == "Authentication successful."


def test_auth_controller_real_create_unlock_lock(isolated_xdg: Path) -> None:
    keyfile_path, _keyfile, _passphrase = _make_keyfile(isolated_xdg)
    state = AppState()
    controller = AuthController(state)

    ok, message = controller.create_vault(PASSPHRASE, str(keyfile_path))
    assert ok is True, message
    assert state.vault_session is not None
    assert state.vault_path is not None
    assert state.status_message == "Vault created and unlocked."

    controller.lock()
    assert state.is_unlocked is False

    ok, message = controller.unlock(PASSPHRASE, str(keyfile_path))
    assert ok is True, message
    assert state.status_message == "Unlocked."

    ok, message = controller.unlock("wrong passphrase value", str(keyfile_path))
    assert ok is False
    assert state.last_error_code is None
    assert state.is_unlocked is False

    # A second create in the same location fails closed and clears the session.
    ok, message = controller.create_vault(PASSPHRASE, str(keyfile_path))
    assert ok is False
    assert message == "A vault already exists in this location."

    # Missing keyfile path is handled without leaking details.
    ok, message = controller.unlock(PASSPHRASE, str(isolated_xdg / "missing.keyfile"))
    assert ok is False
    assert message


def test_vault_service_helpers(isolated_xdg: Path) -> None:
    keyfile_path, _keyfile, _passphrase = _make_keyfile(isolated_xdg)
    paths = vault_service.get_paths()
    assert isinstance(paths, VaultPaths)
    assert paths.vault_path.exists() is False
    vault_service.lock_vault(None)
    vault_service.lock_vault(SimpleNamespace())  # no callable lock attribute
    assert keyfile_path.exists()


def test_backup_service_export_import_round_trip(
    isolated_xdg: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _keyfile_path, keyfile, _passphrase = _make_keyfile(isolated_xdg)
    destination = isolated_xdg / "exported" / "copy.keyfile"
    backup_service.export_keyfile_bytes(keyfile, destination)
    assert destination.stat().st_size == 144
    assert stat.S_IMODE(destination.stat().st_mode) == 0o600
    loaded = backup_service.import_keyfile(destination)
    assert loaded.to_bytes() == keyfile.to_bytes()

    with pytest.raises(TypeError):
        backup_service.export_keyfile_bytes(object(), destination)  # type: ignore[arg-type]

    with pytest.raises(StorageError):
        backup_service.export_keyfile_bytes(keyfile, isolated_xdg)

    # A destination parent that is an existing file must surface as StorageError.
    blocker = isolated_xdg / "blocker"
    blocker.write_bytes(b"x")
    with pytest.raises(StorageError) as mkdir_error:
        backup_service.export_keyfile_bytes(keyfile, blocker / "child.keyfile")
    assert mkdir_error.value.user_message == "Could not export keyfile."

    monkeypatch.setattr(
        backup_service.os, "open", lambda *_a, **_k: (_ for _ in ()).throw(OSError("no"))
    )
    with pytest.raises(StorageError):
        backup_service.export_keyfile_bytes(keyfile, isolated_xdg / "fail" / "child.keyfile")


def test_backup_service_create_verify_restore(isolated_xdg: Path) -> None:
    keyfile_path, keyfile, passphrase = _make_keyfile(isolated_xdg)
    paths = vault_service.get_paths()
    session = vault_service.create_vault(paths, keyfile, passphrase)
    try:
        info = backup_service.create(session)
        assert Path(info.path).exists()
        verified = backup_service.verify(Path(info.path), keyfile, passphrase)
        assert verified.backup_id == info.backup_id
        verified_session = backup_service.verify_session(session, Path(info.path))
        assert verified_session.backup_id == info.backup_id
        backup_service.restore(session, Path(info.path), confirmed=True)
    finally:
        vault_service.lock_vault(session)
    assert keyfile_path.exists()


def test_backup_controller_verify_with_session(isolated_xdg: Path) -> None:
    keyfile_path, keyfile, passphrase = _make_keyfile(isolated_xdg)
    paths = vault_service.get_paths()
    session = vault_service.create_vault(paths, keyfile, passphrase)
    try:
        state = AppState()
        controller = BackupController(state)
        ok, message = controller.verify_with_session(str(isolated_xdg / "missing.mkbackup"))
        assert ok is False
        assert message == "Vault is locked."

        state.vault_session = session
        info = backup_service.create(session)
        ok, message = controller.verify_with_session(str(info.path))
        assert ok is True
        assert message == f"Backup verified: {info.backup_id}"

        ok, message = controller.verify_with_session(str(isolated_xdg / "missing.mkbackup"))
        assert ok is False
        assert message

        with pytest.raises(TypeError):
            backup_service.verify_session(object(), info.path)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            backup_service.export_session_keyfile(object(), isolated_xdg)  # type: ignore[arg-type]
    finally:
        vault_service.lock_vault(session)
    assert keyfile_path.exists()


def test_keyfile_controller_create_and_export_session(isolated_xdg: Path) -> None:
    require_argon2()
    require_unicode_15()
    controller = KeyfileController()
    destination = isolated_xdg / "created.keyfile"
    ok, message = controller.create(PASSPHRASE, str(destination))
    assert ok is True, message
    assert destination.stat().st_size == 144
    assert stat.S_IMODE(destination.stat().st_mode) == 0o600

    ok, message = controller.create(PASSPHRASE, str(destination))
    assert ok is False
    assert message == "Keyfile already exists. Choose a new path."

    ok, message = controller.create(PASSPHRASE, str(isolated_xdg / "missing" / "x.keyfile"))
    assert ok is False
    assert message == "The keyfile folder does not exist."

    ok, message = controller.create(PASSPHRASE, "   ")
    assert ok is False
    assert message == "Select a keyfile destination path."

    ok, message = controller.create("", str(isolated_xdg / "empty-pass.keyfile"))
    assert ok is False
    assert message

    keyfile_path, keyfile, passphrase = _make_keyfile(isolated_xdg)
    paths = vault_service.get_paths()
    session = vault_service.create_vault(paths, keyfile, passphrase)
    try:
        exported = isolated_xdg / "session-copy.keyfile"
        ok, message = controller.export_session(session, str(exported))
        assert ok is True, message
        assert exported.read_bytes() == keyfile_path.read_bytes()

        ok, message = controller.export_session(object(), str(exported))  # type: ignore[arg-type]
        assert ok is False
        assert message
    finally:
        vault_service.lock_vault(session)
    ok, message = controller.export_session(session, str(isolated_xdg / "locked.keyfile"))
    assert ok is False
    assert message


def test_clipboard_service_safe_on_failures(qapp) -> None:
    class BadApp:
        def clipboard(self):
            raise RuntimeError("no clipboard")

    assert clipboard_service.copy_text(BadApp(), "x") is False
    clipboard_service.clear_if_matches(BadApp(), "x")
    clipboard_service.clear_if_matches(None, "x")
    clipboard_service.clear_if_matches(qapp, None)


def test_settings_service_rejects_non_object_and_bad_values(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "settings.json"
    target.write_text("[]", encoding="utf-8")
    assert settings_service.load_settings(target) == settings_service.UiSettings()

    target.write_text('{"clipboard_clear_seconds": "not-a-number"}', encoding="utf-8")
    assert settings_service.load_settings(target) == settings_service.UiSettings()

    monkeypatch.setattr(
        settings_service.os,
        "chmod",
        lambda *_a, **_k: (_ for _ in ()).throw(OSError("no chmod")),
    )
    saved = settings_service.save_settings(settings_service.UiSettings(1, 2, 3), target)
    assert saved == target


def test_settings_save_uses_durable_atomic_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Settings are written through the durable atomic-write path (file + directory fsync)."""
    target = tmp_path / "settings.json"
    calls: list[tuple[Path, bytes]] = []
    real = settings_service.atomic_write_file

    def spy(path: Path, data: bytes) -> None:
        calls.append((path, data))
        return real(path, data)

    monkeypatch.setattr(settings_service, "atomic_write_file", spy)
    settings = settings_service.UiSettings(30, 300, 15)
    saved = settings_service.save_settings(settings, target)
    assert saved == target
    assert len(calls) == 1
    assert calls[0][0] == target
    expected = (
        json.dumps(
            {
                "clipboard_clear_seconds": 30,
                "lock_timeout_seconds": 300,
                "reveal_timeout_seconds": 15,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    ).encode("utf-8")
    assert calls[0][1] == expected
    assert target.read_bytes() == expected
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_formatting_naive_timestamp_and_blank_error() -> None:
    assert format_timestamp("2026-12-05T12:34:56") == "2026-12-05 12:34:56Z"
    assert safe_error_message(RuntimeError("raw")) == (
        "An unexpected error occurred. No secrets were written."
    )


def test_safe_error_message_honors_typed_user_message() -> None:
    typed = MasterKeyError(code="TEST_CODE", message="A fixed, non-secret message.")
    assert safe_error_message(typed) == "A fixed, non-secret message."
    assert safe_error_message(MasterKeyError(code="TEST_CODE", message="   ")) == (
        "An unexpected error occurred. No secrets were written."
    )
    assert safe_error_message(MasterKeyError(code="TEST_CODE")) == "The operation failed."


def test_security_helpers_ignore_broken_widgets() -> None:
    class Broken:
        def clear(self):
            raise RuntimeError("no clear")

        def setText(self, _value):  # noqa: N802 - Qt-style name
            raise RuntimeError("no set")

    clear_line_edit(None)
    clear_line_edit(object())
    clear_line_edit(Broken())
    clear_sensitive_ui(None, object(), Broken())


def test_placeholder_and_browse_views(
    qapp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    placeholder = PlaceholderView("Title", "Body")
    assert placeholder is not None

    chosen = str(tmp_path / "chosen.bin")
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *_a, **_k: (chosen, ""))
    backup = BackupView()
    backup._browse()
    assert backup.path.text() == chosen
    keyfile = KeyfileView()
    keyfile._browse()
    assert keyfile.path.text() == chosen

    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *_a, **_k: ("", ""))
    backup._browse()
    keyfile._browse()
    _ = (placeholder, backup, keyfile)


def test_app_main_entry_point(qapp, isolated_xdg: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = {"exec": 0}

    class FakeApp:
        def setApplicationName(self, _name):  # noqa: N802 - Qt-style name
            return None

        def setOrganizationName(self, _name):  # noqa: N802 - Qt-style name
            return None

        def exec(self) -> int:
            calls["exec"] += 1
            return 0

    import PySide6.QtWidgets as QtWidgets

    monkeypatch.setattr(QtWidgets, "QApplication", lambda *_a, **_k: FakeApp())
    from masterkey.gui import app as gui_app

    assert gui_app.main(["test"]) == 0
    assert calls["exec"] == 1


def test_main_window_deep_handler_paths(
    qapp, isolated_xdg: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from masterkey.gui.main_window import MainWindow

    state = AppState()
    window = MainWindow(state)
    assert window.state is state
    window.navigate("does-not-exist")

    # Unlock/create success and failure branches.
    monkeypatch.setattr(window._auth, "unlock", lambda p, k: (False, "Auth failed."))
    window._handle_unlock()
    assert window._auth_view.message.text() == "Auth failed."
    monkeypatch.setattr(window._auth, "unlock", lambda p, k: (True, "Vault unlocked."))
    window._handle_unlock()
    assert state.status_message == "Vault unlocked."

    monkeypatch.setattr(window._auth, "create_vault", lambda p, k: (False, "Create failed."))
    window._handle_create()
    monkeypatch.setattr(window._auth, "create_vault", lambda p, k: (True, "Vault created."))
    window._handle_create()
    assert state.status_message == "Vault created."

    # Profile add success and error branches.
    state.vault_session = SimpleNamespace(lock=lambda: None)
    monkeypatch.setattr(
        window._profiles,
        "add_profile",
        lambda service, account, policy: SimpleNamespace(profile_id="p1"),
    )
    monkeypatch.setattr(window._profiles, "list_profiles", lambda: ())
    window._handle_add_profile()
    assert window._profiles_view.message.text() == "Added profile p1"

    monkeypatch.setattr(
        window._profiles,
        "add_profile",
        lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("boom")),
    )
    window._handle_add_profile()
    assert "unexpected error" in window._profiles_view.message.text()

    # Remove profile: no selection, confirmed removal, and failure.
    window._profiles_view.list.clear()
    window._handle_remove_profile()
    assert window._profiles_view.message.text() == "Select a profile to remove."

    window._profiles_view.list.addItem("p1 | svc | acc")
    window._profiles_view.list.setCurrentRow(0)
    monkeypatch.setattr(
        "masterkey.gui.main_window.QMessageBox.question",
        lambda *_a, **_k: 16384,  # QMessageBox.StandardButton.Yes
    )
    monkeypatch.setattr(window._profiles, "remove_profile", lambda _pid: None)
    window._handle_remove_profile()
    assert window._profiles_view.message.text() == "Profile removed."

    window._profiles_view.list.addItem("p2 | svc | acc")
    window._profiles_view.list.setCurrentRow(0)
    monkeypatch.setattr(
        window._profiles,
        "remove_profile",
        lambda _pid: (_ for _ in ()).throw(RuntimeError("boom")),
    )
    window._handle_remove_profile()
    assert "unexpected error" in window._profiles_view.message.text()

    # Generate failure branch.
    monkeypatch.setattr(window._profiles, "generate", lambda _pid: (False, "No profile."))
    window._generate_view.output.setText("old")
    window._handle_generate()
    assert window._generate_view.output.text() == ""
    assert window._generate_view.message.text() == "No profile."

    # Restore confirmed and success refresh branch.
    monkeypatch.setattr(
        "masterkey.gui.main_window.QMessageBox.question",
        lambda *_a, **_k: 16384,
    )
    monkeypatch.setattr(window._backup, "restore", lambda path, confirmed: (True, "Restored."))
    window._backup_view.path.setText(str(isolated_xdg / "b.mkbackup"))
    window._handle_backup_restore()
    assert window._backup_view.message.text() == "Restored."

    # Settings save failure branch.
    monkeypatch.setattr(
        window._security,
        "save",
        lambda c, lock, reveal: (_ for _ in ()).throw(RuntimeError("boom")),
    )
    window._handle_save_settings()
    assert "unexpected error" in window._security_view.message.text()

    window.close()
    assert state.is_unlocked is False
    _ = PasswordPolicy()


def test_keyfile_controller_export_session_typed_path(isolated_xdg: Path) -> None:
    require_argon2()
    require_unicode_15()
    keyfile_path, keyfile, passphrase = _make_keyfile(isolated_xdg)
    paths = vault_service.get_paths()
    session = vault_service.create_vault(paths, keyfile, passphrase)
    controller = KeyfileController()
    try:
        typed_directory = isolated_xdg / "backup-copy"
        typed_directory.mkdir(mode=0o700)
        destination = typed_directory / "keyfile-1-bk"
        ok, message = controller.export_session(session, str(destination))
        assert ok is True, message
        assert message == "Keyfile exported."
        assert destination.is_file()
        assert destination.read_bytes() == keyfile_path.read_bytes()
        assert stat.S_IMODE(destination.stat().st_mode) == 0o600

        ok, message = controller.export_session(session, str(typed_directory))
        assert ok is False
        assert message == "Destination is a directory."

        missing = isolated_xdg / "missing-parent" / "x.keyfile"
        ok, message = controller.export_session(session, str(missing))
        assert ok is False
        assert message == "The keyfile folder does not exist."
        assert not missing.parent.exists()
    finally:
        vault_service.lock_vault(session)
    assert keyfile_path.exists()


def test_backup_controller_create_typed_destination(isolated_xdg: Path) -> None:
    require_argon2()
    require_unicode_15()
    keyfile_path, keyfile, passphrase = _make_keyfile(isolated_xdg)
    paths = vault_service.get_paths()
    session = vault_service.create_vault(paths, keyfile, passphrase)
    try:
        state = AppState()
        state.vault_session = session
        controller = BackupController(state)
        typed_directory = isolated_xdg / "backup-copy"
        typed_directory.mkdir(mode=0o700)
        destination = typed_directory / "profile-1-bk"

        ok, message = controller.create(str(destination))
        assert ok is True, message
        assert message == f"Backup created: {destination}"
        assert destination.is_file()
        assert stat.S_IMODE(destination.stat().st_mode) == 0o600

        verified_ok, verified_message = controller.verify_with_session(str(destination))
        assert verified_ok is True, verified_message
        assert verified_message.startswith("Backup verified: ")

        restored_ok, restored_message = controller.restore(str(destination), True)
        assert restored_ok is True, restored_message
        assert restored_message == "Backup restored."

        # Overwriting the same destination is permitted here; the window prompts first.
        ok, message = controller.create(str(destination))
        assert ok is True, message
        assert destination.is_file()

        missing = isolated_xdg / "missing-parent" / "x.mkbackup"
        ok, message = controller.create(str(missing))
        assert ok is False
        assert message == "The backup folder does not exist."
        assert not missing.parent.exists()

        ok, message = controller.create(str(typed_directory))
        assert ok is False
        assert message == "Destination is a directory."

        # A blank destination still uses the default backups directory.
        ok, message = controller.create()
        assert ok is True, message
        default_path = Path(message.split(": ", 1)[1])
        assert default_path.parent == paths.backup_dir
        assert default_path.is_file()
        assert stat.S_IMODE(default_path.stat().st_mode) == 0o600
    finally:
        vault_service.lock_vault(session)
    assert keyfile_path.exists()
