"""Main window shell for MasterKey desktop application."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

try:
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QCloseEvent, QKeySequence, QShortcut
    from PySide6.QtWidgets import (
        QFileDialog,
        QHBoxLayout,
        QLabel,
        QMainWindow,
        QMessageBox,
        QPushButton,
        QTabWidget,
        QVBoxLayout,
        QWidget,
    )
except ModuleNotFoundError as exc:  # pragma: no cover - environment blocker
    raise RuntimeError("PySide6 is required for the MasterKey desktop GUI.") from exc

from masterkey.gui.controllers.auth_controller import AuthController
from masterkey.gui.controllers.backup_controller import BackupController
from masterkey.gui.controllers.generate_controller import GenerateController
from masterkey.gui.controllers.keyfile_controller import KeyfileController
from masterkey.gui.controllers.profile_controller import ProfileController
from masterkey.gui.controllers.security_controller import SecurityController
from masterkey.gui.security import clear_sensitive_ui
from masterkey.gui.services.settings_service import load_settings
from masterkey.gui.views.auth_view import AuthView
from masterkey.gui.views.backup_view import BackupView
from masterkey.gui.views.generate_view import GenerateView
from masterkey.gui.views.help_view import HelpView
from masterkey.gui.views.history_view import HistoryView
from masterkey.gui.views.keyfile_view import KeyfileView
from masterkey.gui.views.profiles_view import ProfilesView
from masterkey.gui.views.security_view import SecurityView

if TYPE_CHECKING:
    from masterkey.gui.state import AppState

SECTIONS = ["vault", "backup", "profiles", "security", "help"]


class MainWindow(QMainWindow):
    """Main navigation shell (vault, backup, profiles, security, help)."""

    def __init__(self, state: AppState) -> None:
        """Initialize the main window and its controllers and views.

        Parameters:
            state: Shared application state for the GUI session.
        """
        super().__init__()
        self._state = state
        self._auth = AuthController(state)
        self._profiles = ProfileController(state)
        self._generate = GenerateController(state)
        self._backup = BackupController(state)
        self._keyfiles = KeyfileController()
        self._security = SecurityController()
        self.setWindowTitle("MasterKey")
        # Compact default that still fits every tab; the window no longer starts
        # at an unnecessarily wide 1000x700.
        self.resize(760, 620)
        self.setMinimumSize(600, 560)

        root = QWidget(self)
        layout = QVBoxLayout(root)
        self._status = QLabel("Locked. Authenticate with passphrase and keyfile.")
        self._status.setAlignment(Qt.AlignmentFlag.AlignLeft)
        self._lock_button = QPushButton("Lock")
        status_row = QHBoxLayout()
        status_row.addWidget(self._status)
        status_row.addStretch(1)
        status_row.addWidget(self._lock_button)
        layout.addLayout(status_row)

        self._tabs = QTabWidget(root)
        self._views: dict[str, QWidget] = {}

        self._auth_view = AuthView()
        self._auth_view.unlock_button.clicked.connect(self._handle_unlock)
        self._auth_view.create_button.clicked.connect(self._handle_create)

        self._profiles_view = ProfilesView()
        self._generate_view = GenerateView()
        self._history_view = HistoryView()
        self._backup_view = BackupView()
        self._keyfile_view = KeyfileView()
        self._security_view = SecurityView()
        self._help_view = HelpView()

        # Vault tab contains auth + generate (transient) for minimal flow.
        vault_page = QWidget()
        vault_layout = QVBoxLayout(vault_page)
        vault_layout.addWidget(self._auth_view)
        vault_layout.addWidget(self._generate_view)
        self._tabs.addTab(vault_page, "Vault")
        self._views["vault"] = vault_page

        profiles_page = QWidget()
        profiles_layout = QVBoxLayout(profiles_page)
        profiles_layout.addWidget(self._profiles_view)
        profiles_layout.addWidget(self._history_view)
        self._tabs.addTab(profiles_page, "Profiles")
        self._views["profiles"] = profiles_page

        backup_page = QWidget()
        backup_layout = QVBoxLayout(backup_page)
        backup_layout.addWidget(self._backup_view)
        backup_layout.addWidget(self._keyfile_view)
        self._tabs.addTab(backup_page, "Backup")
        self._views["backup"] = backup_page

        self._tabs.addTab(self._security_view, "Security")
        self._views["security"] = self._security_view
        self._tabs.addTab(self._help_view, "Help")
        self._views["help"] = self._help_view

        layout.addWidget(self._tabs)
        self.setCentralWidget(root)

        self._wire_actions()
        self._load_settings()
        self._apply_lock_state()
        self.navigate("vault")

    @property
    def state(self) -> AppState:
        """Return the shared application state."""
        return self._state

    def navigate(self, section: str) -> None:
        """Switch to the named section, ignoring unknown names.

        Parameters:
            section: Section name such as ``vault``, ``backup``, or ``profiles``.
        """
        key = section.lower()
        if key not in self._views:
            return
        self._tabs.setCurrentWidget(self._views[key])

    def _wire_actions(self) -> None:
        self._profiles_view.add_button.clicked.connect(self._handle_add_profile)
        self._profiles_view.update_button.clicked.connect(self._handle_update_profile)
        self._profiles_view.remove_button.clicked.connect(self._handle_remove_profile)
        self._profiles_view.list.itemSelectionChanged.connect(self._handle_profile_selected)
        self._profiles_view.use_in_generate_button.clicked.connect(self._handle_send_profile_id)
        self._generate_view.generate_button.clicked.connect(self._handle_generate)
        self._generate_view.copy_button.clicked.connect(self._handle_copy)
        self._generate_view.clear_button.clicked.connect(self._handle_clear_generated)
        self._backup_view.create_button.clicked.connect(self._handle_backup_create)
        self._backup_view.verify_button.clicked.connect(self._handle_backup_verify)
        self._backup_view.restore_button.clicked.connect(self._handle_backup_restore)
        self._keyfile_view.export_button.clicked.connect(self._handle_keyfile_export)
        self._keyfile_view.import_button.clicked.connect(self._handle_keyfile_import)
        self._auth_view.create_keyfile_button.clicked.connect(self._handle_create_keyfile)
        self._security_view.save_button.clicked.connect(self._handle_save_settings)
        self._lock_button.clicked.connect(self.lock_ui)
        self._lock_shortcut = QShortcut(QKeySequence("Ctrl+L"), self)
        self._lock_shortcut.activated.connect(self.lock_ui)

    def _load_settings(self) -> None:
        s = load_settings()
        self._security_view.clipboard_clear_seconds.setValue(s.clipboard_clear_seconds)
        self._security_view.lock_timeout_seconds.setValue(s.lock_timeout_seconds)
        self._security_view.reveal_timeout_seconds.setValue(s.reveal_timeout_seconds)

    def _apply_lock_state(self) -> None:
        locked = not self._state.is_unlocked
        self._status.setText(
            self._state.status_message
            or ("Locked. Authenticate with passphrase and keyfile." if locked else "Unlocked.")
        )

    def show_status(self, message: str) -> None:
        """Record and display a non-secret status message.

        Parameters:
            message: Status text to show.
        """
        self._state.status_message = str(message)
        self._status.setText(str(message))

    def lock_ui(self) -> None:
        """Lock the vault and clear every sensitive or stale session field."""
        self._auth.lock()
        self._auth_view.clear_sensitive()
        clear_sensitive_ui(
            self._auth_view.keyfile_input,
            self._profiles_view.service,
            self._profiles_view.account,
            self._backup_view.path,
            self._keyfile_view.path,
            self._generate_view.profile_id,
        )
        self._profiles_view.policy_form.reset()
        self._profiles_view.list.clear()
        self._profiles_view.use_in_generate_button.setEnabled(False)
        self._state.selected_profile_id = None
        self._history_view.list.clear()
        self._history_view.message.clear()
        self._generate_view.output.clear()
        self._generate_view.message.clear()
        self._profiles_view.message.clear()
        self._backup_view.message.clear()
        self._keyfile_view.message.clear()
        self._auth_view.set_message("")
        self._apply_lock_state()
        self.navigate("vault")

    def _require_unlocked(self) -> bool:
        if self._state.is_unlocked:
            return True
        self.show_status("Vault is locked. Authenticate first.")
        return False

    def _handle_unlock(self) -> None:
        ok, msg = self._auth.unlock(
            self._auth_view.passphrase_input.text(), self._auth_view.keyfile_input.text()
        )
        self._auth_view.clear_sensitive()
        self._auth_view.set_message(msg)
        if ok:
            self._state.status_message = msg
            self._refresh_profiles()
        self._apply_lock_state()

    def _handle_create(self) -> None:
        ok, msg = self._auth.create_vault(
            self._auth_view.passphrase_input.text(), self._auth_view.keyfile_input.text()
        )
        self._auth_view.clear_sensitive()
        self._auth_view.set_message(msg)
        if ok:
            self._state.status_message = msg
            self._refresh_profiles()
        self._apply_lock_state()

    def _refresh_profiles(self) -> None:
        self._profiles_view.list.clear()
        self._profiles_view.use_in_generate_button.setEnabled(False)
        self._state.selected_profile_id = None
        self._history_view.list.clear()
        if not self._state.is_unlocked:
            return
        for p in self._profiles.list_profiles():
            pid = getattr(p, "profile_id", "")
            service = getattr(p, "service", "")
            account = getattr(p, "account", "")
            self._profiles_view.list.addItem(f"{pid} | {service} | {account}")
            for h in getattr(p, "history", []) or []:
                self._history_view.list.addItem(
                    f"{pid} v{getattr(h, 'profile_version', '?')} {getattr(h, 'updated_at', '')}"
                )

    def _handle_add_profile(self) -> None:
        if not self._require_unlocked():
            return
        try:
            policy = self._profiles_view.policy_form.to_policy()
            profile = self._profiles.add_profile(
                self._profiles_view.service.text(),
                self._profiles_view.account.text(),
                policy,
            )
            self._profiles_view.message.setText(
                f"Added profile {getattr(profile, 'profile_id', '')}"
            )
            self._refresh_profiles()
        except Exception as exc:
            from masterkey.gui.formatting import safe_error_message

            self._profiles_view.message.setText(safe_error_message(exc))

    def _handle_profile_selected(self) -> None:
        item = self._profiles_view.list.currentItem()
        if not item:
            self._profiles_view.use_in_generate_button.setEnabled(False)
            self._state.selected_profile_id = None
            return
        profile_id = item.text().split("|", 1)[0].strip()
        self._profiles_view.use_in_generate_button.setEnabled(bool(profile_id))
        for profile in self._profiles.list_profiles():
            if getattr(profile, "profile_id", "") != profile_id:
                continue
            self._state.selected_profile_id = profile_id
            self._profiles_view.service.setText(getattr(profile, "service", ""))
            self._profiles_view.account.setText(getattr(profile, "account", ""))
            to_policy = getattr(getattr(profile, "policy", None), "to_policy", None)
            if callable(to_policy):
                self._profiles_view.policy_form.set_policy(to_policy())
            return
        self._profiles_view.use_in_generate_button.setEnabled(False)
        self._state.selected_profile_id = None

    def _handle_send_profile_id(self) -> None:
        """Send only the selected profile ID to the Generate Password field."""
        item = self._profiles_view.list.currentItem()
        if not item:
            self._profiles_view.message.setText("Select a profile first.")
            return
        profile_id = item.text().split("|", 1)[0].strip()
        if not profile_id:
            self._profiles_view.message.setText("Select a profile first.")
            return
        self._state.selected_profile_id = profile_id
        self._generate_view.profile_id.setText(profile_id)
        self._generate_view.message.setText("Profile ID ready. Click Generate.")
        self.show_status("Profile ID ready in Generate Password.")
        self.navigate("vault")
        self._generate_view.profile_id.setFocus()

    def _handle_update_profile(self) -> None:
        if not self._require_unlocked():
            return
        item = self._profiles_view.list.currentItem()
        if not item:
            self._profiles_view.message.setText("Select a profile to update.")
            return
        profile_id = item.text().split("|", 1)[0].strip()
        confirm = QMessageBox.question(
            self,
            "Confirm update",
            "Update the selected profile? Changes to service, account, or policy "
            "increment the profile version and may change generated passwords.",
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return
        try:
            policy = self._profiles_view.policy_form.to_policy()
            profile = self._profiles.update_profile(
                profile_id,
                service=self._profiles_view.service.text(),
                account=self._profiles_view.account.text(),
                policy=policy,
                confirmed=True,
            )
            self._profiles_view.message.setText(
                f"Updated profile {getattr(profile, 'profile_id', '')}"
            )
            self._refresh_profiles()
        except Exception as exc:
            from masterkey.gui.formatting import safe_error_message

            self._profiles_view.message.setText(safe_error_message(exc))

    def _handle_remove_profile(self) -> None:
        if not self._require_unlocked():
            return
        item = self._profiles_view.list.currentItem()
        if not item:
            self._profiles_view.message.setText("Select a profile to remove.")
            return
        profile_id = item.text().split("|", 1)[0].strip()
        confirm = QMessageBox.question(
            self,
            "Confirm removal",
            "Remove selected profile and its history from active vault content?",
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return
        try:
            self._profiles.remove_profile(profile_id)
            self._profiles_view.message.setText("Profile removed.")
            self._refresh_profiles()
        except Exception as exc:
            from masterkey.gui.formatting import safe_error_message

            self._profiles_view.message.setText(safe_error_message(exc))

    def _handle_generate(self) -> None:
        if not self._require_unlocked():
            return
        ok, value = self._profiles.generate(self._generate_view.profile_id.text().strip())
        if ok:
            self._generate_view.output.setText(value)
            self._generate_view.message.setText("Password generated (transient).")
        else:
            self._generate_view.output.clear()
            self._generate_view.message.setText(value)

    def _handle_copy(self) -> None:
        try:
            from PySide6.QtWidgets import QApplication

            app = QApplication.instance()
        except Exception:
            app = None
        _ok, msg = self._generate.copy_generated(app)
        self._generate_view.message.setText(msg)

    def _handle_clear_generated(self) -> None:
        try:
            from PySide6.QtWidgets import QApplication

            app = QApplication.instance()
        except Exception:
            app = None
        self._generate.clear_generated(app)
        self._generate_view.output.clear()
        self._generate_view.message.setText("Cleared.")

    def _handle_backup_create(self) -> None:
        if not self._require_unlocked():
            return
        typed = self._backup_view.path.text().strip()
        if typed and Path(typed).is_file():
            confirm = QMessageBox.question(
                self,
                "Confirm overwrite",
                "Overwrite the existing file at the selected destination?",
            )
            if confirm != QMessageBox.StandardButton.Yes:
                return
        _ok, msg = self._backup.create(typed or None)
        self._backup_view.message.setText(msg)

    def _handle_backup_verify(self) -> None:
        if not self._require_unlocked():
            return
        path = self._backup_view.path.text().strip()
        if not path:
            self._backup_view.message.setText("Select a backup file.")
            return
        _ok, msg = self._backup.verify_with_session(path)
        self._backup_view.message.setText(msg)

    def _handle_backup_restore(self) -> None:
        if not self._require_unlocked():
            return
        confirm = QMessageBox.question(
            self, "Confirm restore", "Restore backup? This replaces vault content after validation."
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return
        ok, msg = self._backup.restore(self._backup_view.path.text().strip(), confirmed=True)
        self._backup_view.message.setText(msg)
        if ok:
            self._refresh_profiles()

    def _handle_keyfile_export(self) -> None:
        if not self._require_unlocked():
            return
        destination = self._keyfile_view.path.text().strip()
        if not destination:
            destination, _selected_filter = QFileDialog.getSaveFileName(
                self, "Export keyfile", "masterkey.keyfile"
            )
            if not destination:
                return
        if Path(destination).is_file():
            confirm = QMessageBox.question(
                self,
                "Confirm overwrite",
                "Overwrite the existing file at the selected destination?",
            )
            if confirm != QMessageBox.StandardButton.Yes:
                return
        session = self._state.vault_session
        if session is None:
            self.show_status("Vault is locked. Authenticate first.")
            return
        ok, msg = self._keyfiles.export_session(session, destination)
        self._keyfile_view.message.setText(msg)
        if ok:
            self._keyfile_view.path.setText(destination)

    def _handle_create_keyfile(self) -> None:
        ok, msg = self._keyfiles.create(
            self._auth_view.passphrase_input.text(),
            self._auth_view.keyfile_input.text(),
        )
        self._auth_view.set_message(msg)
        if ok:
            self._auth_view.clear_sensitive()

    def _handle_keyfile_import(self) -> None:
        _ok, _kf, msg = self._keyfiles.import_verify(self._keyfile_view.path.text().strip())
        self._keyfile_view.message.setText(msg)

    def _handle_save_settings(self) -> None:
        try:
            s = self._security.save(
                self._security_view.clipboard_clear_seconds.value(),
                self._security_view.lock_timeout_seconds.value(),
                self._security_view.reveal_timeout_seconds.value(),
            )
            self._security_view.message.setText(
                f"Saved (clipboard={s.clipboard_clear_seconds}, "
                f"lock={s.lock_timeout_seconds}, reveal={s.reveal_timeout_seconds})."
            )
        except Exception as exc:
            from masterkey.gui.formatting import safe_error_message

            self._security_view.message.setText(safe_error_message(exc))

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802 - Qt override name
        """Lock the vault before the window closes.

        Parameters:
            event: The Qt close event.
        """
        self.lock_ui()
        super().closeEvent(event)
