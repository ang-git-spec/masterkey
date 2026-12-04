"""Profile controller."""

from __future__ import annotations

from masterkey.gui.formatting import safe_error_code, safe_error_message
from masterkey.gui.services import profile_service
from masterkey.gui.state import AppState
from masterkey.policy.model import PasswordPolicy


class ProfileController:
    def __init__(self, state: AppState) -> None:
        self.state = state

    def list_profiles(self):
        if not self.state.vault_session:
            return ()
        return profile_service.list_profiles(self.state.vault_session)

    def add_profile(self, service: str, account: str, policy: PasswordPolicy):
        if not self.state.vault_session:
            raise RuntimeError("Vault is locked.")
        return profile_service.add_profile(self.state.vault_session, service=service, account=account, policy=policy)

    def update_profile(self, profile_id: str, *, service=None, account=None, policy=None, algorithm_version=None, confirmed=False):
        if not self.state.vault_session:
            raise RuntimeError("Vault is locked.")
        return profile_service.update_profile(
            self.state.vault_session,
            profile_id,
            service=service,
            account=account,
            policy=policy,
            algorithm_version=algorithm_version,
            confirmed=confirmed,
        )

    def remove_profile(self, profile_id: str) -> None:
        if not self.state.vault_session:
            raise RuntimeError("Vault is locked.")
        profile_service.remove_profile(self.state.vault_session, profile_id)

    def generate(self, profile_id: str) -> tuple[bool, str]:
        try:
            if not self.state.vault_session:
                return False, "Vault is locked."
            result = self.state.vault_session.generate(profile_id)
            # GeneratedPassword may be an object with .value or a string-like; keep transient only.
            value = getattr(result, "password", None) or getattr(result, "value", None) or str(result)
            self.state.generated_password = value
            return True, value
        except Exception as exc:
            self.state.last_error_code = safe_error_code(exc)
            return False, safe_error_message(exc)
