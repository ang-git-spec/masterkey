"""Profile controller."""

from __future__ import annotations

from masterkey.gui.formatting import safe_error_code, safe_error_message
from masterkey.gui.services import profile_service
from masterkey.gui.state import AppState
from masterkey.policy.model import PasswordPolicy
from masterkey.vault.content import StoredProfile


class ProfileController:
    """Coordinate stored-profile listing, mutation, and generation."""

    def __init__(self, state: AppState) -> None:
        """Initialize the controller.

        Parameters:
            state: Shared application state holding the current vault session.
        """
        self.state = state

    def list_profiles(self) -> tuple[StoredProfile, ...]:
        """Return stored profiles, or an empty tuple when the vault is locked."""
        if not self.state.vault_session:
            return ()
        return profile_service.list_profiles(self.state.vault_session)

    def add_profile(self, service: str, account: str, policy: PasswordPolicy) -> StoredProfile:
        """Add one profile to the unlocked vault.

        Parameters:
            service: Service display text.
            account: Account display text.
            policy: Password policy for the profile.

        Returns:
            The newly stored profile.

        Raises:
            RuntimeError: If the vault is locked.
        """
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
        """Update one profile, preserving derivation-relevant history.

        Parameters:
            profile_id: Identifier of the profile to update.
            service: New service display text, if changing.
            account: New account display text, if changing.
            policy: New password policy, if changing.
            algorithm_version: New algorithm version, if changing.
            confirmed: Explicit confirmation for derivation-relevant changes.

        Returns:
            The updated stored profile.

        Raises:
            RuntimeError: If the vault is locked.
        """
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
        """Remove one profile and its history from the unlocked vault.

        Parameters:
            profile_id: Identifier of the profile to remove.

        Raises:
            RuntimeError: If the vault is locked.
        """
        if not self.state.vault_session:
            raise RuntimeError("Vault is locked.")
        profile_service.remove_profile(self.state.vault_session, profile_id)

    def generate(self, profile_id: str) -> tuple[bool, str]:
        """Generate a password from a stored profile and retain it in state.

        Parameters:
            profile_id: Identifier of the stored profile.

        Returns:
            ``(True, password)`` on success or ``(False, message)`` on failure.
        """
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
