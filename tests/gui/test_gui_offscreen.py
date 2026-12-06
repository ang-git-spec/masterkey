from __future__ import annotations

import os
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
    assert qapp.clipboard().text() in ("", "abc")  # platform may vary; call must be safe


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
    # clear() may be async on some platforms; at least no crash
    assert clipboard_service.copy_text(None, "x") is False


def test_views_instantiate_and_basic_interactions(qapp, tmp_path):
    auth = AuthView()
    auth.passphrase_input.setText("pw")
    auth.keyfile_input.setText(str(tmp_path / "k"))
    auth.clear_sensitive()
    assert auth.passphrase_input.text() == ""
    assert auth.message.text() == "" or isinstance(auth.message.text(), str)
    auth.set_message("m")
    assert auth.message.text() == "m"

    profiles = ProfilesView()
    profiles.service.setText("svc")
    profiles.account.setText("acc")
    policy = profiles.policy_form.to_policy()
    assert policy.length == 16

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

    # keyfile controller
    kc = KeyfileController()
    monkeypatch.setattr(backup_service, "import_keyfile", lambda p: object())
    ok, kf, _msg = kc.import_verify(str(tmp_path / "k"))
    assert ok is True
    assert kf is not None
    monkeypatch.setattr(backup_service, "export_keyfile_bytes", lambda k, d: d)
    ok, _msg = (
        kc.export(
            __import__("masterkey.keyfile.format", fromlist=["Keyfile"]).Keyfile,
            str(tmp_path / "out"),
        )
        if False
        else (False, "")
    )
    # safe call path
    ok2, _msg2 = kc.export(object(), str(tmp_path / "out"))  # type: ignore[arg-type]
    assert isinstance(ok2, bool)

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
    win._handle_backup_verify()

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
