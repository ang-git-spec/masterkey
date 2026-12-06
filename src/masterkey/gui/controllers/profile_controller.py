"""Profile controller."""

from __future__ import annotations

from masterkey.gui.formatting import safe_error_code, safe_error_message
from masterkey.gui.services import profile_service
from masterkey.gui.state import AppState
from masterkey.policy.model import PasswordPolicy
from masterkey.vault.content import StoredProfile


class ProfileController:
    def __init__(self, state: AppState) -> None:
        self.state = state

    def list_profiles(self) -> tuple[StoredProfile, ...]:
        if not self.state.vault_session:
            return ()
        return profile_service.list_profiles(self.state.vault_session)

    def add_profile(self, service: str, account: str, policy: PasswordPolicy) -> StoredProfile:
        if not self.state.vault_session:
            raise RuntimeError("Vault is locked.")
        return profile_service.add_profile(
            self.state.vault_session, service=service, account=account, policy=policy
        )

    def update_profile(
        self,
        profile_id: str,
        *,
        service: str | None = None,
        account: str | None = None,
        policy: PasswordPolicy | None = None,
        algorithm_version: int | None = None,
        confirmed: bool = False,
    ) -> StoredProfile:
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
            generated = self.state.vault_session.generate(profile_id)
            value = generated.value
            self.state.generated_password = value
            return True, value
        except Exception as exc:
            self.state.last_error_code = safe_error_code(exc)
            return False, safe_error_message(exc)
