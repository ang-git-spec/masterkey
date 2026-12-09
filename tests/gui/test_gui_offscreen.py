from __future__ import annotations

import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from masterkey.errors import MasterKeyError
from masterkey.gui.controllers.backup_controller import BackupController
from masterkey.gui.controllers.generate_controller import GenerateController
from masterkey.gui.controllers.keyfile_controller import KeyfileController
from masterkey.gui.controllers.profile_controller import ProfileController
from masterkey.gui.controllers.security_controller import SecurityController
from masterkey.gui.formatting import format_timestamp, safe_error_code, safe_error_message
from masterkey.gui.security import clear_clipboard_if_matches, clear_sensitive_ui
from masterkey.gui.services import clipboard_service, settings_service
from masterkey.gui.state import AppState
from masterkey.gui.views.auth_view import AuthView
from masterkey.gui.views.backup_view import BackupView
from masterkey.gui.views.generate_view import GenerateView
from masterkey.gui.views.help_view import HelpView
from masterkey.gui.views.history_view import HistoryView
from masterkey.gui.views.keyfile_view import KeyfileView
from masterkey.gui.views.profiles_view import ProfilesView
from masterkey.gui.views.security_view import SecurityView
from masterkey.keyfile.service import create_keyfile
from masterkey.secrets import Passphrase


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    return app


class _FakeSession:
    def __init__(self):
        self.locked = False
        self.generated = []
        self.content = SimpleNamespace(profiles=[])

    def lock(self):
        self.locked = True

    def generate(self, profile_id):
        self.generated.append(profile_id)
        return SimpleNamespace(value="generated-password")

    def add_profile(self, **kwargs):
        p = SimpleNamespace(
            profile_id="p1",
            service=kwargs.get("service"),
            account=kwargs.get("account"),
            history=[],
        )
        self.content.profiles.append(p)
        return p

    def remove_profile(self, profile_id):
        self.content.profiles = [p for p in self.content.profiles if p.profile_id != profile_id]

    def list_profiles(self):
        return tuple(self.content.profiles)


def test_app_state_clear_sensitive_locks_session():
    state = AppState()
    session = _FakeSession()
    state.vault_session = session
    state.generated_password = "secret-temp"
    state.selected_profile_id = "p1"
    state.last_error_code = "X"
    state.set_sensitive_field("k", "v")
    assert state.is_unlocked is True
    state.clear_sensitive()
    assert state.is_unlocked is False
    assert state.generated_password is None
    assert state.selected_profile_id is None
    assert state.last_error_code is None
    assert state.get_sensitive_field("k") is None
    assert session.locked is True
    assert "Locked" in state.status_message


def test_formatting_and_security_helpers(qapp):
    assert format_timestamp(None) == "(unknown)"
    assert format_timestamp("2026-12-05T12:34:56Z") == "2026-12-05 12:34:56Z"
    assert format_timestamp("not-a-ts") == "not-a-ts"

    err = MasterKeyError("boom")
    msg = safe_error_message(err)
    assert isinstance(msg, str)
    assert msg
    assert (
        safe_error_message(RuntimeError("x"))
        == "An unexpected error occurred. No secrets were written."
    )
    assert safe_error_code(RuntimeError("x")) is None
    # code may be None/default depending on class; just ensure call is safe
    _ = safe_error_code(err)

    class W:
        def __init__(self):
            self.cleared = False
            self.text = "x"

        def clear(self):
            self.cleared = True
            self.text = ""

        def setText(self, t):  # noqa: N802 - mimics the Qt API
            self.text = t

    w = W()
    clear_sensitive_ui(w)
    assert w.text == ""
    clear_clipboard_if_matches(qapp, None)
    qapp.clipboard().setText("abc")
    clear_clipboard_if_matches(qapp, "zzz")
    assert qapp.clipboard().text() == "abc"
    clear_clipboard_if_matches(qapp, "abc")
    assert qapp.clipboard().text() == ""


def test_settings_service_load_save_and_validate(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    # missing file -> defaults
    s = settings_service.load_settings()
    assert s.clipboard_clear_seconds == 30
    # save valid
    p = settings_service.save_settings(settings_service.UiSettings(10, 20, 30))
    assert p.exists()
    s2 = settings_service.load_settings()
    assert (s2.clipboard_clear_seconds, s2.lock_timeout_seconds, s2.reveal_timeout_seconds) == (
        10,
        20,
        30,
    )
    # invalid
    with pytest.raises(ValueError):
        settings_service.save_settings(settings_service.UiSettings(-1, 0, 0))
    # malformed file -> defaults
    bad = tmp_path / "masterkey" / "ui-settings.json"
    bad.write_text("{not json", encoding="utf-8")
    s3 = settings_service.load_settings()
    assert s3.lock_timeout_seconds == 300


def test_clipboard_service(qapp):
    qapp.clipboard().clear()
    assert clipboard_service.copy_text(qapp, "hello") is True
    assert qapp.clipboard().text() == "hello"
    clipboard_service.clear_if_matches(qapp, "nope")
    assert qapp.clipboard().text() == "hello"
    clipboard_service.clear_if_matches(qapp, "hello")
    assert qapp.clipboard().text() == ""
    assert clipboard_service.copy_text(None, "x") is False


def test_clipboard_helpers_force_empty_when_clear_is_noop():
    class NoopClearClipboard:
        """Fake clipboard emulating Wayland, where clear() leaves the selection."""

        def __init__(self):
            self.value = "secret"
            self.set_calls = []

        def text(self):
            return self.value

        def clear(self):
            return

        def setText(self, value):  # noqa: N802 - mimics the Qt API
            self.value = value
            self.set_calls.append(value)

    class FakeApp:
        def __init__(self, clipboard):
            self._clipboard = clipboard

        def clipboard(self):
            return self._clipboard

    for helper in (clear_clipboard_if_matches, clipboard_service.clear_if_matches):
        clipboard = NoopClearClipboard()
        helper(FakeApp(clipboard), "secret")
        assert clipboard.value == ""
        assert clipboard.set_calls == [""]

        clipboard = NoopClearClipboard()
        helper(FakeApp(clipboard), "different")
        assert clipboard.value == "secret"
        assert clipboard.set_calls == []


def test_clipboard_helpers_force_empty_when_clear_raises():
    class RaisingClearClipboard:
        def __init__(self):
            self.value = "secret"

        def text(self):
            return self.value

        def clear(self):
            raise RuntimeError("clear unavailable")

        def setText(self, value):  # noqa: N802 - mimics the Qt API
            self.value = value

    class FakeApp:
        def __init__(self, clipboard):
            self._clipboard = clipboard

        def clipboard(self):
            return self._clipboard

    for helper in (clear_clipboard_if_matches, clipboard_service.clear_if_matches):
        clipboard = RaisingClearClipboard()
        helper(FakeApp(clipboard), "secret")
        assert clipboard.value == ""


def test_views_instantiate_and_basic_interactions(qapp, tmp_path):
    auth = AuthView()
    auth.passphrase_input.setText("pw")
    auth.keyfile_input.setText(str(tmp_path / "k"))
    auth.clear_sensitive()
    assert auth.passphrase_input.text() == ""
    assert auth.message.text() == "" or isinstance(auth.message.text(), str)
    auth.set_message("m")
    assert auth.message.text() == "m"
    assert auth.create_keyfile_button.text() == "Create Keyfile"

    profiles = ProfilesView()
    profiles.service.setText("svc")
    profiles.account.setText("acc")
    policy = profiles.policy_form.to_policy()
    assert policy.length == 16
    profiles.policy_form.length.setValue(24)
    profiles.policy_form.set_policy(policy)
    assert profiles.policy_form.length.value() == 16

    gen = GenerateView()
    gen.profile_id.setText("p1")
    gen.output.setText("x")
    gen.message.setText("msg")
    assert gen.profile_id.text() == "p1"

    backup = BackupView()
    backup.path.setText(str(tmp_path / "b.mkbackup"))
    assert "b.mkbackup" in backup.path.text()

    keyfile = KeyfileView()
    keyfile.path.setText(str(tmp_path / "k.key"))
    assert keyfile.path.text().endswith("k.key")

    sec = SecurityView()
    sec.clipboard_clear_seconds.setValue(12)
    sec.lock_timeout_seconds.setValue(34)
    sec.reveal_timeout_seconds.setValue(56)
    assert sec.clipboard_clear_seconds.value() == 12

    hist = HistoryView()
    hist.list.addItem("item")
    assert hist.list.count() == 1

    helpv = HelpView()
    labels = helpv.findChildren(__import__("PySide6.QtWidgets", fromlist=["QLabel"]).QLabel)
    assert any("Security limitations" in (label.text() or "") for label in labels)

    # keep widgets alive
    _ = (auth, profiles, gen, backup, keyfile, sec, hist, helpv, policy)


def test_controllers_with_fake_state(tmp_path, monkeypatch):
    state = AppState()
    # generate/copy
    gen = GenerateController(state)
    ok, _msg = gen.copy_generated(None)
    assert ok is False
    state.generated_password = "tmp-pass"

    # fake app clipboard
    class FakeClipboard:
        def __init__(self):
            self.t = ""

        def setText(self, t):  # noqa: N802 - mimics the Qt API
            self.t = t

        def text(self):
            return self.t

        def clear(self):
            self.t = ""

    class FakeApp:
        def clipboard(self):
            return FakeClipboard()

    app = FakeApp()
    ok, _msg = gen.copy_generated(app)
    assert ok is True
    gen.clear_generated(app)
    assert state.generated_password is None

    # profile controller
    pc = ProfileController(state)
    assert pc.list_profiles() == ()
    from masterkey.policy.model import PasswordPolicy

    with pytest.raises(RuntimeError):
        pc.add_profile("s", "a", PasswordPolicy())
    session = _FakeSession()
    state.vault_session = session
    p = pc.add_profile(
        "svc",
        "acc",
        __import__("masterkey.policy.model", fromlist=["PasswordPolicy"]).PasswordPolicy(),
    )
    assert p.profile_id == "p1"
    ok, value = pc.generate("p1")
    assert ok is True
    assert value == "generated-password"
    pc.remove_profile("p1")
    assert session.content.profiles == []

    # backup controller
    bc = BackupController(state)
    # monkeypatch backup_service
    from masterkey.gui.services import backup_service

    monkeypatch.setattr(
        backup_service, "create", lambda s: SimpleNamespace(path=str(tmp_path / "b.mkbackup"))
    )
    ok, _msg = bc.create()
    assert ok is True
    monkeypatch.setattr(
        backup_service, "verify", lambda p, k, passphrase: SimpleNamespace(backup_id="id")
    )
    ok, _msg = bc.verify(str(tmp_path / "b"), object(), object())
    assert ok is True
    monkeypatch.setattr(backup_service, "restore", lambda s, p, confirmed=False: None)
    ok, _msg = bc.restore(str(tmp_path / "b"), True)
    assert ok is True

    # keyfile controller: import verification and export round trip.
    kc = KeyfileController()
    monkeypatch.setattr(backup_service, "import_keyfile", lambda p: object())
    ok, kf, _msg = kc.import_verify(str(tmp_path / "k"))
    assert ok is True
    assert kf is not None

    passphrase = Passphrase.from_text("synthetic controller passphrase")
    source = create_keyfile(passphrase, tmp_path / "source.keyfile")
    destination = tmp_path / "exported.keyfile"
    ok, message = kc.export(source, str(destination))
    assert ok is True, message
    assert destination.read_bytes() == (tmp_path / "source.keyfile").read_bytes()

    # Safe failure path for a non-keyfile object.
    ok2, _msg2 = kc.export(object(), str(tmp_path / "bad.keyfile"))  # type: ignore[arg-type]
    assert ok2 is False

    # security controller
    sc = SecurityController()
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    settings = sc.save(1, 2, 3)
    assert settings.clipboard_clear_seconds == 1
    loaded = sc.load()
    assert loaded.lock_timeout_seconds == 2


def test_main_window_smoke_offscreen(qapp, tmp_path, monkeypatch):
    # isolate settings
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))

    from masterkey.gui.main_window import MainWindow
    from masterkey.gui.services import backup_service

    # avoid dialogs and real backup side effects
    monkeypatch.setattr("masterkey.gui.main_window.QMessageBox.question", lambda *a, **k: 0)

    state = AppState()
    win = MainWindow(state)
    win.show()
    assert win.windowTitle() == "MasterKey"
    win.navigate("backup")
    win.navigate("profiles")
    win.navigate("security")
    win.navigate("help")
    win.navigate("vault")

    # locked-state handlers should be safe
    win._handle_generate()
    win._handle_copy()
    win._handle_clear_generated()
    win._handle_backup_create()
    win._handle_backup_restore()
    win._handle_add_profile()
    win._handle_remove_profile()

    # fake unlock flow by monkeypatching controller methods
    monkeypatch.setattr(win._auth, "unlock", lambda p, k: (True, "Vault unlocked."))
    win._auth_view.passphrase_input.setText("passphrase")
    win._auth_view.keyfile_input.setText(str(tmp_path / "k.key"))
    win._handle_unlock()
    assert state.status_message == "Vault unlocked."

    # populate fake session/profile
    session = _FakeSession()
    state.vault_session = session
    session.content.profiles = [
        SimpleNamespace(
            profile_id="p1",
            service="svc",
            account="acc",
            history=[SimpleNamespace(profile_version=1, updated_at="2026-12-05T00:00:00Z")],
        )
    ]
    win._refresh_profiles()
    assert win._profiles_view.list.count() == 1
    assert win._history_view.list.count() == 1

    # generate/copy/clear
    win._generate_view.profile_id.setText("p1")
    win._handle_generate()
    assert win._generate_view.output.text() == "generated-password"
    win._handle_copy()
    win._handle_clear_generated()
    assert win._generate_view.output.text() == ""

    # backup handlers
    monkeypatch.setattr(
        backup_service, "create", lambda s: SimpleNamespace(path=str(tmp_path / "b.mkbackup"))
    )
    monkeypatch.setattr(backup_service, "restore", lambda s, p, confirmed=False: None)
    win._handle_backup_create()
    win._backup_view.path.setText(str(tmp_path / "b.mkbackup"))
    win._handle_backup_restore()
    monkeypatch.setattr(
        win._backup, "verify_with_session", lambda path: (True, "Backup verified: id")
    )
    win._handle_backup_verify()
    assert win._backup_view.message.text() == "Backup verified: id"

    # keyfile import
    monkeypatch.setattr(win._keyfiles, "import_verify", lambda p: (True, object(), "ok"))
    win._handle_keyfile_import()

    # settings save
    win._security_view.clipboard_clear_seconds.setValue(9)
    win._security_view.lock_timeout_seconds.setValue(99)
    win._security_view.reveal_timeout_seconds.setValue(19)
    win._handle_save_settings()
    assert "Saved" in win._security_view.message.text()

    # close/lock
    win.close()
    assert state.is_unlocked is False


def test_main_window_lock_export_verify_update_and_keyfile_creation(qapp, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))

    from masterkey.gui.main_window import MainWindow

    state = AppState()
    win = MainWindow(state)
    win.show()

    # Lock button and Ctrl+L shortcut lock an unlocked session.
    state.vault_session = _FakeSession()
    win._lock_button.click()
    assert state.is_unlocked is False
    state.vault_session = _FakeSession()
    win._lock_shortcut.activated.emit()
    assert state.is_unlocked is False

    # Locked handlers refuse with the unlock prompt instead of acting.
    win._handle_keyfile_export()
    assert win._status.text() == "Vault is locked. Authenticate first."
    win._handle_backup_verify()
    assert win._status.text() == "Vault is locked. Authenticate first."

    state.vault_session = _FakeSession()

    # Export: cancelled dialog, overwrite refusal, overwrite confirmation, success.
    monkeypatch.setattr(
        "masterkey.gui.main_window.QFileDialog.getSaveFileName", lambda *a, **k: ("", "")
    )
    win._handle_keyfile_export()
    assert win._keyfile_view.message.text() == ""

    destination = tmp_path / "exported.keyfile"
    destination.write_bytes(b"existing")
    calls = {"count": 0}

    def fake_export_session(session, path):
        calls["count"] += 1
        return True, "Keyfile exported."

    monkeypatch.setattr(win._keyfiles, "export_session", fake_export_session)
    monkeypatch.setattr(
        "masterkey.gui.main_window.QFileDialog.getSaveFileName",
        lambda *a, **k: (str(destination), ""),
    )
    monkeypatch.setattr("masterkey.gui.main_window.QMessageBox.question", lambda *a, **k: 0)
    win._handle_keyfile_export()
    assert calls["count"] == 0

    monkeypatch.setattr("masterkey.gui.main_window.QMessageBox.question", lambda *a, **k: 16384)
    win._handle_keyfile_export()
    assert calls["count"] == 1
    assert win._keyfile_view.message.text() == "Keyfile exported."
    assert win._keyfile_view.path.text() == str(destination)

    # Verify: empty path, success, and failure messages.
    monkeypatch.setattr(
        win._backup, "verify_with_session", lambda path: (True, "Backup verified: abc")
    )
    win._backup_view.path.setText("")
    win._handle_backup_verify()
    assert win._backup_view.message.text() == "Select a backup file."
    win._backup_view.path.setText(str(tmp_path / "backup.mkbackup"))
    win._handle_backup_verify()
    assert win._backup_view.message.text() == "Backup verified: abc"
    monkeypatch.setattr(win._backup, "verify_with_session", lambda path: (False, "Bad backup."))
    win._handle_backup_verify()
    assert win._backup_view.message.text() == "Bad backup."

    # Profile update: no selection, selection population, refusal, success, and failure.
    win._profiles_view.list.clear()
    win._profiles_view.list.itemSelectionChanged.emit()
    win._handle_update_profile()
    assert win._profiles_view.message.text() == "Select a profile to update."

    policy_snapshot = win._profiles_view.policy_form.to_policy()
    state.vault_session.content.profiles = [
        SimpleNamespace(profile_id="p0", service="other", account="other", history=[]),
        SimpleNamespace(
            profile_id="p1",
            service="svc",
            account="acc",
            policy=SimpleNamespace(to_policy=lambda: policy_snapshot),
            history=[],
        ),
    ]
    win._refresh_profiles()
    win._profiles_view.list.setCurrentRow(1)
    assert win._profiles_view.service.text() == "svc"
    assert win._profiles_view.account.text() == "acc"

    win._profiles_view.service.setText("svc2")
    win._profiles_view.account.setText("acc2")
    win._profiles_view.message.clear()
    monkeypatch.setattr("masterkey.gui.main_window.QMessageBox.question", lambda *a, **k: 65536)
    win._handle_update_profile()
    assert win._profiles_view.message.text() == ""

    captured = {}

    def fake_update(profile_id, **kwargs):
        captured["profile_id"] = profile_id
        captured["service"] = kwargs.get("service")
        captured["account"] = kwargs.get("account")
        captured["confirmed"] = kwargs.get("confirmed")
        return SimpleNamespace(profile_id=profile_id)

    monkeypatch.setattr(win._profiles, "update_profile", fake_update)
    monkeypatch.setattr("masterkey.gui.main_window.QMessageBox.question", lambda *a, **k: 16384)
    win._handle_update_profile()
    assert captured == {
        "profile_id": "p1",
        "service": "svc2",
        "account": "acc2",
        "confirmed": True,
    }
    assert win._profiles_view.message.text() == "Updated profile p1"

    win._profiles_view.list.addItem("p1 | svc | acc")
    win._profiles_view.list.setCurrentRow(1)
    monkeypatch.setattr(
        win._profiles,
        "update_profile",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")),
    )
    win._handle_update_profile()
    assert "unexpected error" in win._profiles_view.message.text()

    # Standalone keyfile creation clears the passphrase only on success.
    monkeypatch.setattr(
        win._keyfiles, "create", lambda p, d: (True, "Keyfile created and verified.")
    )
    win._auth_view.passphrase_input.setText("synthetic keyfile passphrase")
    win._handle_create_keyfile()
    assert win._auth_view.message.text() == "Keyfile created and verified."
    assert win._auth_view.passphrase_input.text() == ""
    assert win._auth_view.passphrase_input.echoMode().name == "Password"

    monkeypatch.setattr(win._keyfiles, "create", lambda p, d: (False, "Keyfile already exists."))
    win._auth_view.passphrase_input.setText("synthetic keyfile passphrase")
    win._handle_create_keyfile()
    assert win._auth_view.message.text() == "Keyfile already exists."
    assert win._auth_view.passphrase_input.text() == "synthetic keyfile passphrase"

    win.close()
    assert state.is_unlocked is False


def test_main_window_typed_export_and_backup_destinations(qapp, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))

    from masterkey.gui.main_window import MainWindow

    state = AppState()
    win = MainWindow(state)
    win.show()
    state.vault_session = _FakeSession()

    # Keyfile Export: a pre-filled path bypasses the save dialog entirely.
    dialog = {"calls": 0}

    def dialog_empty(*_args, **_kwargs):
        dialog["calls"] += 1
        return "", ""

    monkeypatch.setattr("masterkey.gui.main_window.QFileDialog.getSaveFileName", dialog_empty)
    exported: list[str] = []

    def fake_export_session(session, destination):
        exported.append(destination)
        target = Path(destination)
        target.write_bytes(b"k" * 144)
        target.chmod(0o600)
        return True, "Keyfile exported."

    monkeypatch.setattr(win._keyfiles, "export_session", fake_export_session)

    typed = tmp_path / "typed-export.keyfile"
    win._keyfile_view.path.setText(str(typed))
    win._handle_keyfile_export()
    assert dialog["calls"] == 0
    assert exported == [str(typed)]
    assert typed.is_file()
    assert stat.S_IMODE(typed.stat().st_mode) == 0o600
    assert win._keyfile_view.message.text() == "Keyfile exported."
    assert win._keyfile_view.path.text() == str(typed)

    # An existing typed target prompts; refusal exports nothing.
    questions: list[tuple[object, ...]] = []
    monkeypatch.setattr(
        "masterkey.gui.main_window.QMessageBox.question",
        lambda *args, **_kwargs: questions.append(args) or 0,
    )
    win._keyfile_view.message.clear()
    win._handle_keyfile_export()
    assert len(questions) == 1
    assert exported == [str(typed)]
    assert win._keyfile_view.message.text() == ""

    monkeypatch.setattr("masterkey.gui.main_window.QMessageBox.question", lambda *a, **k: 16384)
    win._handle_keyfile_export()
    assert exported == [str(typed), str(typed)]
    assert win._keyfile_view.message.text() == "Keyfile exported."

    # An empty path still falls back to the save dialog.
    dialog_target = tmp_path / "dialog-export.keyfile"

    def dialog_with_path(*_args, **_kwargs):
        dialog["calls"] += 1
        return str(dialog_target), "Keyfile (*.keyfile)"

    monkeypatch.setattr("masterkey.gui.main_window.QFileDialog.getSaveFileName", dialog_with_path)
    win._keyfile_view.path.setText("")
    win._handle_keyfile_export()
    assert dialog["calls"] == 1
    assert exported[-1] == str(dialog_target)

    # Backup Create: a typed destination is passed through; blank uses the default.
    created: list[str | None] = []

    def fake_backup_create(destination=None):
        created.append(destination)
        target = Path(destination) if destination else tmp_path / "default.mkbackup"
        return True, f"Backup created: {target}"

    monkeypatch.setattr(win._backup, "create", fake_backup_create)
    win._backup_view.path.setText("")
    win._handle_backup_create()
    assert created == [None]
    assert win._backup_view.message.text() == (f"Backup created: {tmp_path / 'default.mkbackup'}")

    typed_backup = tmp_path / "backup-copy" / "profile-1-bk"
    typed_backup.parent.mkdir()
    win._backup_view.path.setText(str(typed_backup))
    win._handle_backup_create()
    assert created[-1] == str(typed_backup)
    assert win._backup_view.message.text() == f"Backup created: {typed_backup}"

    # An existing destination asks for overwrite confirmation first.
    typed_backup.write_bytes(b"existing")
    confirmations: list[tuple[object, ...]] = []
    monkeypatch.setattr(
        "masterkey.gui.main_window.QMessageBox.question",
        lambda *args, **_kwargs: confirmations.append(args) or 0,
    )
    before = len(created)
    win._handle_backup_create()
    assert len(confirmations) == 1
    assert len(created) == before

    monkeypatch.setattr("masterkey.gui.main_window.QMessageBox.question", lambda *a, **k: 16384)
    win._handle_backup_create()
    assert len(created) == before + 1
    assert created[-1] == str(typed_backup)

    win.close()
    assert state.is_unlocked is False


def test_profiles_use_id_button_state_and_clean_profile_id(qapp, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))

    from masterkey.gui.main_window import MainWindow

    state = AppState()
    win = MainWindow(state)
    win.show()
    session = _FakeSession()
    session.content.profiles = [
        SimpleNamespace(
            profile_id="profile-abc-123",
            service="Mail Service",
            account="user@example.invalid",
            policy=None,
            history=[],
        )
    ]
    state.vault_session = session
    win._refresh_profiles()

    button = win._profiles_view.use_in_generate_button
    assert button.text() == "Use Profile ID"
    assert button.isEnabled() is False

    win._profiles_view.list.setCurrentRow(0)
    assert button.isEnabled() is True
    assert state.selected_profile_id == "profile-abc-123"
    assert win._profiles_view.service.text() == "Mail Service"
    assert win._profiles_view.account.text() == "user@example.invalid"

    button.click()
    assert win._generate_view.profile_id.text() == "profile-abc-123"
    assert "|" not in win._generate_view.profile_id.text()
    assert "Mail Service" not in win._generate_view.profile_id.text()
    assert win._tabs.currentWidget() is win._views["vault"]
    assert win._generate_view.message.text() == "Profile ID ready. Click Generate."
    assert win._status.text() == "Profile ID ready in Generate Password."

    win._profiles_view.list.setCurrentRow(-1)
    assert button.isEnabled() is False
    assert state.selected_profile_id is None

    # No selection is handled without changing the Generate field.
    win._generate_view.profile_id.setText("unchanged")
    win._generate_view.message.clear()
    win._handle_send_profile_id()
    assert win._generate_view.profile_id.text() == "unchanged"
    assert win._profiles_view.message.text() == "Select a profile first."

    # A refresh drops the selection and disables the button again.
    win._profiles_view.list.setCurrentRow(0)
    assert button.isEnabled() is True
    win._refresh_profiles()
    assert button.isEnabled() is False
    assert state.selected_profile_id is None

    win.close()
    assert state.is_unlocked is False


def test_policy_layout_and_buttons_are_compact(qapp, tmp_path, monkeypatch):
    from PySide6.QtWidgets import QGridLayout, QSizePolicy

    from masterkey.gui.main_window import MainWindow
    from masterkey.gui.widgets.policy_form import PolicyForm
    from masterkey.policy.model import PasswordPolicy

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))

    form = PolicyForm()
    assert isinstance(form.layout(), QGridLayout)
    # Three compact rows at their natural height, never vertically stretched.
    assert form.sizeHint().height() <= 120
    assert form.sizePolicy().verticalPolicy() == QSizePolicy.Policy.Maximum
    # Spin boxes stay narrow so the form does not force a wide window.
    for spin in (form.length, form.min_upper, form.min_lower, form.min_digits, form.min_symbols):
        assert spin.maximumWidth() <= 64

    policy = PasswordPolicy(
        length=20,
        upper=False,
        lower=True,
        digits=True,
        symbols=False,
        min_upper=0,
        min_lower=2,
        min_digits=3,
        min_symbols=0,
        excluded=("a", "b", "a"),
    )
    form.set_policy(policy)
    loaded = form.to_policy()
    assert (loaded.length, loaded.upper, loaded.lower, loaded.digits, loaded.symbols) == (
        20,
        False,
        True,
        True,
        False,
    )
    assert (loaded.min_upper, loaded.min_lower, loaded.min_digits, loaded.min_symbols) == (
        0,
        2,
        3,
        0,
    )
    assert loaded.excluded == ("a", "b")

    # Existing clamping and excluded-character handling still work.
    form.length.setValue(1)
    assert form.length.value() == 8
    form.min_upper.setValue(999)
    assert form.min_upper.value() == 128
    form.excluded.setText("aabbcc")
    assert form.to_policy().excluded == ("a", "b", "c")

    view = ProfilesView()
    assert view.list.minimumHeight() == 80
    assert view.list.maximumHeight() == 150
    assert view.list.sizePolicy().verticalPolicy() == QSizePolicy.Policy.Maximum
    assert view.use_in_generate_button.isEnabled() is False
    for button in (
        view.add_button,
        view.update_button,
        view.remove_button,
        view.use_in_generate_button,
    ):
        assert button.sizeHint().width() <= 110

    win = MainWindow(AppState())
    assert (win.width(), win.height()) == (760, 620)
    assert (win.minimumWidth(), win.minimumHeight()) == (600, 560)
    win.show()
    assert (win.width(), win.height()) == (760, 620)
    assert win._profiles_view.list.maximumHeight() == 150
    win.close()


def test_lock_clears_sensitive_and_stale_view_fields(qapp, tmp_path, monkeypatch):
    from masterkey.gui.main_window import MainWindow
    from masterkey.policy.model import PasswordPolicy

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))

    state = AppState()
    win = MainWindow(state)
    win.show()

    session = _FakeSession()
    session.content.profiles = [
        SimpleNamespace(
            profile_id="profile-123",
            service="Mail Service",
            account="user@example.invalid",
            policy=SimpleNamespace(
                to_policy=lambda: PasswordPolicy(
                    length=24,
                    upper=True,
                    lower=True,
                    digits=False,
                    symbols=False,
                    min_upper=2,
                    min_lower=2,
                    min_digits=0,
                    min_symbols=0,
                    excluded=("x",),
                )
            ),
            history=[SimpleNamespace(profile_version=1, updated_at="2026-12-05T00:00:00Z")],
        )
    ]
    state.vault_session = session
    win._refresh_profiles()
    win._profiles_view.list.setCurrentRow(0)
    assert win._profiles_view.use_in_generate_button.isEnabled() is True
    assert state.selected_profile_id == "profile-123"
    assert win._profiles_view.policy_form.to_policy().length == 24

    win._auth_view.keyfile_input.setText(str(tmp_path / "keyfile-1"))
    win._auth_view.passphrase_input.setText("synthetic passphrase")
    win._auth_view.set_message("old auth message")
    win._backup_view.path.setText(str(tmp_path / "backup.mkbackup"))
    win._backup_view.message.setText("old backup message")
    win._keyfile_view.path.setText(str(tmp_path / "export.keyfile"))
    win._keyfile_view.message.setText("old keyfile message")
    win._generate_view.profile_id.setText("profile-123")
    win._generate_view.output.setText("generated-password")
    win._generate_view.message.setText("old generate message")
    win._profiles_view.message.setText("old profile message")

    win._lock_button.click()

    assert state.is_unlocked is False
    assert session.locked is True
    assert win._auth_view.passphrase_input.text() == ""
    assert win._auth_view.keyfile_input.text() == ""
    assert win._auth_view.message.text() == ""
    assert win._profiles_view.list.count() == 0
    assert win._profiles_view.service.text() == ""
    assert win._profiles_view.account.text() == ""
    assert win._profiles_view.policy_form.to_policy() == PasswordPolicy()
    assert win._profiles_view.use_in_generate_button.isEnabled() is False
    assert state.selected_profile_id is None
    assert win._history_view.list.count() == 0
    assert win._history_view.message.text() == ""
    assert win._backup_view.path.text() == ""
    assert win._backup_view.message.text() == ""
    assert win._keyfile_view.path.text() == ""
    assert win._keyfile_view.message.text() == ""
    assert win._generate_view.profile_id.text() == ""
    assert win._generate_view.output.text() == ""
    assert win._generate_view.message.text() == ""
    assert win._profiles_view.message.text() == ""
    assert win._status.text() == "Locked. Authenticate with passphrase and keyfile."
    assert win._tabs.currentWidget() is win._views["vault"]

    # A later unlock with a newly typed path still works cleanly.
    captured = {}

    def fake_unlock(passphrase_text, keyfile_path):
        captured["passphrase"] = passphrase_text
        captured["keyfile"] = keyfile_path
        state.vault_session = _FakeSession()
        return True, "Vault unlocked."

    monkeypatch.setattr(win._auth, "unlock", fake_unlock)
    win._auth_view.passphrase_input.setText("new synthetic passphrase")
    win._auth_view.keyfile_input.setText(str(tmp_path / "new.keyfile"))
    win._handle_unlock()
    assert captured == {
        "passphrase": "new synthetic passphrase",
        "keyfile": str(tmp_path / "new.keyfile"),
    }
    assert state.is_unlocked is True

    # A create-vault flow with another new keyfile path also works.
    captured.clear()

    def fake_create(passphrase_text, keyfile_path):
        captured["passphrase"] = passphrase_text
        captured["keyfile"] = keyfile_path
        state.vault_session = _FakeSession()
        return True, "Vault created and unlocked."

    monkeypatch.setattr(win._auth, "create_vault", fake_create)
    win._auth_view.passphrase_input.setText("create synthetic passphrase")
    win._auth_view.keyfile_input.setText(str(tmp_path / "created.keyfile"))
    win._handle_create()
    assert captured == {
        "passphrase": "create synthetic passphrase",
        "keyfile": str(tmp_path / "created.keyfile"),
    }
    assert state.is_unlocked is True

    win.close()
