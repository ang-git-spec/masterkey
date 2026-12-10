"""Vault session orchestration: create, unlock, mutate, recover, and re-encrypt.

Every operation verifies both secrets through Feature 001, follows the approved unlock
order, fails closed, and updates the best-effort rollback marker only after a successful
re-read and validation.
"""

from __future__ import annotations

import secrets
import warnings
from datetime import datetime

from masterkey.constants import (
    AEAD_NONCE_SIZE,
    AEAD_TAG_SIZE,
    BACKUP_COUNTER_MIN,
    GENERATION_MIN,
    MAX_BACKUP_COUNTER,
    MAX_GENERATION,
    VAULT_CIPHER,
    VAULT_CONTENT_VERSION,
    VAULT_ENVELOPE_VERSION,
    VAULT_FORMAT,
    VAULT_MAX_FILE_BYTES,
)
from masterkey.errors import (
    CODE_VAULT_ALREADY_EXISTS,
    CODE_VAULT_UNAVAILABLE,
    ConfirmationRequiredError,
    MasterKeyError,
    StorageError,
    VaultContentError,
    VaultFormatError,
)
from masterkey.generation.generator import GeneratedPassword, generate_password
from masterkey.keyfile.format import Keyfile
from masterkey.policy.model import PasswordPolicy
from masterkey.secrets import Passphrase
from masterkey.vault import profile_store
from masterkey.vault.content import (
    Preferences,
    StoredProfile,
    VaultContent,
    format_timestamp,
    increment_content_for_write,
    parse_content,
    serialize_content,
)
from masterkey.vault.crypto import (
    decrypt_vault_content,
    derive_vault_key,
    encrypt_vault_content,
)
from masterkey.vault.envelope import VaultEnvelope, parse_vault_envelope
from masterkey.vault.marker import (
    RollbackMarker,
    read_marker,
    require_marker_confirmation,
    write_marker,
)
from masterkey.vault.storage import (
    VaultPaths,
    acquire_vault_lock,
    atomic_write_file,
    atomic_write_vault,
    ensure_vault_directories,
    preserve_pre_restore,
    read_bounded,
    recovery_candidates,
)


class VaultSession:
    """An unlocked vault session with in-memory content and a best-effort locked state."""

    __slots__ = ("_content", "_k_vault", "_keyfile", "_passphrase", "_paths")

    def __init__(
        self,
        paths: VaultPaths,
        keyfile: Keyfile,
        passphrase: Passphrase,
        k_vault: bytes,
        content: VaultContent,
    ) -> None:
        """Initialize an unlocked session.

        Parameters:
            paths: Resolved vault storage locations.
            keyfile: The keyfile that unlocked the vault.
            passphrase: The master passphrase held for this session.
            k_vault: The derived 32-byte vault key.
            content: The validated decrypted vault content.
        """
        self._paths = paths
        self._keyfile = keyfile
        self._passphrase = passphrase
        self._k_vault = bytearray(k_vault)
        self._content = content

    @classmethod
    def create(
        cls,
        paths: VaultPaths,
        keyfile: Keyfile,
        passphrase: Passphrase,
        *,
        now: datetime | None = None,
    ) -> VaultSession:
        """Create, persist, re-read, and validate a new vault."""
        if not isinstance(paths, VaultPaths):
            raise TypeError("paths must be VaultPaths")
        k_vault = derive_vault_key(keyfile, passphrase)
        ensure_vault_directories(paths)
        if paths.vault_path.exists():
            raise StorageError(
                code=CODE_VAULT_ALREADY_EXISTS,
                message="A vault already exists in this location.",
            )
        timestamp = format_timestamp(now)
        content = VaultContent(
            content_version=VAULT_CONTENT_VERSION,
            vault_id=secrets.token_bytes(16).hex(),
            generation=GENERATION_MIN,
            backup_counter=BACKUP_COUNTER_MIN,
            created_at=timestamp,
            updated_at=timestamp,
            profiles=(),
            preferences=Preferences(),
        )
        envelope = _build_envelope(content, keyfile, k_vault)
        with acquire_vault_lock(paths):
            atomic_write_vault(paths, envelope.serialize())
            loaded = _read_validated_content(paths, keyfile, k_vault)
            write_marker(
                paths.marker_path,
                vault_id=loaded.vault_id,
                generation=loaded.generation,
            )
        return cls(paths, keyfile, passphrase, k_vault, loaded)

    @classmethod
    def unlock(
        cls,
        paths: VaultPaths,
        keyfile: Keyfile,
        passphrase: Passphrase,
        *,
        rollback_confirmed: bool = False,
        now: datetime | None = None,
    ) -> VaultSession:
        """Unlock a vault after keyfile, passphrase, AEAD, content, and marker checks."""
        del now  # accepted for API symmetry; unlock does not mutate content timestamps
        if not isinstance(paths, VaultPaths):
            raise TypeError("paths must be VaultPaths")
        k_vault = derive_vault_key(keyfile, passphrase)
        if not paths.vault_path.is_file():
            candidates = recovery_candidates(paths)
            message = (
                "The vault is missing. A previous copy is available for recovery."
                if candidates
                else "The vault is unavailable. No current vault was found."
            )
            raise StorageError(code=CODE_VAULT_UNAVAILABLE, message=message)
        content = _read_validated_content(paths, keyfile, k_vault)
        marker = _read_marker_best_effort(paths)
        if marker is not None:
            require_marker_confirmation(
                marker,
                vault_id=content.vault_id,
                generation=content.generation,
                confirmed=rollback_confirmed,
            )
        write_marker(
            paths.marker_path,
            vault_id=content.vault_id,
            generation=content.generation,
        )
        return cls(paths, keyfile, passphrase, k_vault, content)

    @classmethod
    def recover_prior_copy(
        cls,
        paths: VaultPaths,
        keyfile: Keyfile,
        passphrase: Passphrase,
        *,
        confirmed: bool = False,
        rollback_confirmed: bool = False,
        now: datetime | None = None,
    ) -> VaultSession:
        """Offer and, after confirmation, restore a prior or pre-restore copy.

        The recovery copy is never deleted automatically. If no current vault exists,
        the application never silently starts empty.
        """
        if paths.vault_path.exists():
            raise StorageError()
        candidates = recovery_candidates(paths)
        if not candidates:
            raise StorageError(
                code=CODE_VAULT_UNAVAILABLE,
                message="The vault is unavailable. No recoverable copy was found.",
            )
        if not confirmed:
            raise ConfirmationRequiredError()
        source = candidates[0]
        data = read_bounded(source, VAULT_MAX_FILE_BYTES, error_type=VaultFormatError)
        atomic_write_file(paths.vault_path, data)
        return cls.unlock(
            paths,
            keyfile,
            passphrase,
            rollback_confirmed=rollback_confirmed,
            now=now,
        )

    @property
    def content(self) -> VaultContent:
        """Return the current validated in-memory content."""
        self._require_unlocked()
        return self._content

    @property
    def paths(self) -> VaultPaths:
        """Return the resolved storage paths."""
        return self._paths

    def add_profile(
        self,
        service: str,
        account: str,
        policy: PasswordPolicy,
        *,
        now: datetime | None = None,
    ) -> StoredProfile:
        """Add a profile and persist it in one ordinary content write."""
        current = self.content
        profile_store.warn_if_duplicate(current, service, account)
        changed, profile = profile_store.add_profile(
            current,
            service,
            account,
            policy,
            now=format_timestamp(now),
        )
        persisted = self._persist_ordinary(profiles=changed.profiles, now=now)
        return next(item for item in persisted.profiles if item.profile_id == profile.profile_id)

    def update_profile(
        self,
        profile_id: str,
        *,
        service: str | None = None,
        account: str | None = None,
        policy: PasswordPolicy | None = None,
        algorithm_version: int | None = None,
        confirmed: bool = False,
        now: datetime | None = None,
    ) -> StoredProfile:
        """Update a profile, preserving bounded history for derivation changes."""
        current = self.content
        changed, profile = profile_store.update_profile(
            current,
            profile_id,
            service=service,
            account=account,
            policy=policy,
            algorithm_version=algorithm_version,
            confirmed=confirmed,
            now=format_timestamp(now),
        )
        if changed is current:
            return profile
        persisted = self._persist_ordinary(profiles=changed.profiles, now=now)
        return next(item for item in persisted.profiles if item.profile_id == profile_id)

    def remove_profile(self, profile_id: str) -> None:
        """Remove a profile and its history in one ordinary content write."""
        changed = profile_store.remove_profile(self.content, profile_id)
        self._persist_ordinary(profiles=changed.profiles)

    def set_preferences(
        self,
        preferences: Preferences,
        *,
        now: datetime | None = None,
    ) -> None:
        """Persist preference changes without touching profile versions or history."""
        if not isinstance(preferences, Preferences):
            raise TypeError("preferences must be Preferences")
        if preferences == self.content.preferences:
            return
        self._persist_ordinary(preferences=preferences, now=now)

    def generate(self, profile_id: str) -> GeneratedPassword:
        """Generate from a stored profile without reading the vault file again."""
        content = self.content
        profile = next(
            (item for item in content.profiles if item.profile_id == profile_id),
            None,
        )
        if profile is None:
            raise KeyError(profile_id)
        self._require_unlocked()
        assert self._keyfile is not None
        assert self._passphrase is not None
        return generate_password(
            self._keyfile,
            self._passphrase,
            profile_store.stored_profile_to_service(profile),
        )

    def save(self, *, now: datetime | None = None) -> VaultContent:
        """Force one ordinary content write, incrementing generation by exactly one."""
        return self._persist_ordinary(now=now)

    def lock(self) -> None:
        """Clear session references on a best-effort basis; erasure is not guaranteed.

        The master passphrase buffer is overwritten (best effort) before its reference is
        dropped so the passphrase bytes are not left in memory after the session locks.
        """
        if isinstance(self._k_vault, bytearray):
            for index in range(len(self._k_vault)):
                self._k_vault[index] = 0
        passphrase = self._passphrase
        self._passphrase = None  # type: ignore[assignment]
        if isinstance(passphrase, Passphrase):
            passphrase.close()
        self._content = None  # type: ignore[assignment]
        self._keyfile = None  # type: ignore[assignment]

    def replace_keyfile(
        self,
        new_keyfile: Keyfile,
        new_passphrase: Passphrase,
        *,
        confirmed: bool = False,
        now: datetime | None = None,
    ) -> VaultContent:
        """Re-encrypt the vault under a new keyfile and passphrase.

        The old keyfile remains necessary for old backups. Changing KDF parameters in
        place on the same key material is refused; a new keyfile is required.

        The exclusive advisory lock is held for the full read-modify-write cycle
        per FR-026; contention returns a clear "vault is in use" error.
        """
        with acquire_vault_lock(self._paths):
            # Keep the locked-session guard explicit; the value itself is not needed here.
            self._require_unlocked()
            if not confirmed:
                raise ConfirmationRequiredError()
            old = self._keyfile
            assert old is not None
            if (
                new_keyfile.salt == old.salt
                and new_keyfile.key_material == old.key_material
                and new_keyfile.kdf_params != old.kdf_params
            ):
                raise VaultFormatError()
            new_k_vault = derive_vault_key(new_keyfile, new_passphrase)
            warnings.warn(
                "The vault was re-encrypted. Old backups require the previous keyfile.",
                UserWarning,
                stacklevel=2,
            )
            next_content = self._next_ordinary(now=now)
            envelope = _build_envelope(next_content, new_keyfile, new_k_vault)
            atomic_write_vault(self._paths, envelope.serialize())
            loaded = _read_validated_content(self._paths, new_keyfile, new_k_vault)
            write_marker(
                self._paths.marker_path,
                vault_id=loaded.vault_id,
                generation=loaded.generation,
            )
            old_passphrase = self._passphrase
            for index in range(len(self._k_vault)):
                self._k_vault[index] = 0
            self._k_vault = bytearray(new_k_vault)
            self._keyfile = new_keyfile
            self._passphrase = new_passphrase
            self._content = loaded
            # _require_unlocked() guarantees _passphrase is not None here; by
            # construction it is a Passphrase, so closing is always safe.
            old_passphrase.close()
            return loaded

    # Internal seams used by the backup service and tests. They never expose plaintext
    # or derived keys as public package API.
    def _require_unlocked(self) -> None:
        """Raise when the session has been locked."""
        if self._content is None or self._keyfile is None or self._passphrase is None:
            raise StorageError(
                code=CODE_VAULT_UNAVAILABLE,
                message="The vault session is locked.",
            )

    def _content_value(self) -> VaultContent:
        """Return content for the backup service after checking the lock."""
        return self.content

    def _keyfile_value(self) -> Keyfile:
        """Return the session keyfile for the backup service."""
        self._require_unlocked()
        assert self._keyfile is not None
        return self._keyfile

    def _passphrase_value(self) -> Passphrase:
        """Return the session passphrase for the backup service."""
        self._require_unlocked()
        assert self._passphrase is not None
        return self._passphrase

    def _vault_key_value(self) -> bytes:
        """Return a copy of ``K_vault`` for the backup service's counter write."""
        self._require_unlocked()
        return bytes(self._k_vault)

    def _persist_ordinary(
        self,
        *,
        profiles: tuple[StoredProfile, ...] | None = None,
        preferences: Preferences | None = None,
        backup_counter: int | None = None,
        now: datetime | None = None,
    ) -> VaultContent:
        """Persist an ordinary content write with exactly one generation increment."""
        # Keep the locked-session guard explicit; the value itself is not needed here.
        self._require_unlocked()
        next_content = self._next_ordinary(
            profiles=profiles,
            preferences=preferences,
            backup_counter=backup_counter,
            now=now,
        )
        return self._write_exact(next_content)

    def _next_ordinary(
        self,
        *,
        profiles: tuple[StoredProfile, ...] | None = None,
        preferences: Preferences | None = None,
        backup_counter: int | None = None,
        now: datetime | None = None,
    ) -> VaultContent:
        """Build the next ordinary content state without writing it."""
        current = self.content
        timestamp = format_timestamp(now)
        selected_profiles = current.profiles if profiles is None else profiles
        selected_preferences = current.preferences if preferences is None else preferences
        selected_counter = current.backup_counter if backup_counter is None else backup_counter
        if (
            not isinstance(selected_counter, int)
            or isinstance(selected_counter, bool)
            or not (BACKUP_COUNTER_MIN <= selected_counter <= MAX_BACKUP_COUNTER)
        ):
            raise VaultContentError()
        return increment_content_for_write(
            current,
            updated_at=timestamp,
            profiles=selected_profiles,
            preferences=selected_preferences,
            backup_counter=selected_counter,
        )

    def _write_exact(self, content: VaultContent) -> VaultContent:
        """Encrypt, atomically write, re-read, validate, and update the marker.

        The exclusive advisory lock is held for the full read-modify-write cycle
        per FR-026; contention returns a clear "vault is in use" error.
        """
        with acquire_vault_lock(self._paths):
            self._require_unlocked()
            if content.generation > MAX_GENERATION:
                raise VaultContentError()
            k_vault = bytes(self._k_vault)
            assert self._keyfile is not None
            envelope = _build_envelope(content, self._keyfile, k_vault)
            atomic_write_vault(self._paths, envelope.serialize())
            loaded = _read_validated_content(self._paths, self._keyfile, k_vault)
            write_marker(
                self._paths.marker_path,
                vault_id=loaded.vault_id,
                generation=loaded.generation,
            )
            self._content = loaded
            return loaded

    def _persist_restore(
        self,
        content: VaultContent,
        *,
        now: datetime | None = None,
    ) -> VaultContent:
        """Persist a restore result, preserving the current vault first.

        The caller computes ``max(current, source) + 1``. This method re-checks the
        invariants so a direct internal call can never write an ordinary increment or a
        generation that moves backward.
        """
        current = self.content
        if content.vault_id != current.vault_id:
            raise VaultContentError()
        if content.generation <= current.generation:
            raise VaultContentError()
        if content.generation > MAX_GENERATION:
            raise VaultContentError()
        timestamp = format_timestamp(now)
        if timestamp < current.updated_at:
            raise VaultContentError()
        restored = VaultContent(
            content_version=content.content_version,
            vault_id=current.vault_id,
            generation=content.generation,
            backup_counter=max(current.backup_counter, content.backup_counter),
            created_at=current.created_at,
            updated_at=timestamp,
            profiles=content.profiles,
            preferences=content.preferences,
        )
        preserve_pre_restore(self._paths)
        return self._write_exact(restored)


def _build_envelope(
    content: VaultContent,
    keyfile: Keyfile,
    k_vault: bytes,
) -> VaultEnvelope:
    """Serialize content and build one freshly encrypted envelope."""
    if content.generation > MAX_GENERATION:
        raise VaultContentError()
    plaintext = serialize_content(content)
    from masterkey.vault.envelope import KdfProfile

    kdf = KdfProfile.from_keyfile(keyfile)
    import hashlib

    keyfile_id = hashlib.sha256(keyfile.to_bytes()).digest()
    temporary = VaultEnvelope(
        format=VAULT_FORMAT,
        envelope_version=VAULT_ENVELOPE_VERSION,
        cipher=VAULT_CIPHER,
        vault_id=bytes.fromhex(content.vault_id),
        generation=content.generation,
        keyfile_id=keyfile_id,
        kdf=kdf,
        nonce=b"\x00" * AEAD_NONCE_SIZE,
        ciphertext=b"",
        tag=b"\x00" * AEAD_TAG_SIZE,
    )
    aad = temporary.associated_data()
    nonce, ciphertext, tag = encrypt_vault_content(k_vault, plaintext, aad)
    return VaultEnvelope(
        format=VAULT_FORMAT,
        envelope_version=VAULT_ENVELOPE_VERSION,
        cipher=VAULT_CIPHER,
        vault_id=temporary.vault_id,
        generation=content.generation,
        keyfile_id=keyfile_id,
        kdf=kdf,
        nonce=nonce,
        ciphertext=ciphertext,
        tag=tag,
    )


def _read_validated_content(
    paths: VaultPaths,
    keyfile: Keyfile,
    k_vault: bytes,
) -> VaultContent:
    """Read, parse, authenticate, decrypt, and validate the current vault."""
    data = read_bounded(
        paths.vault_path,
        VAULT_MAX_FILE_BYTES,
        error_type=VaultFormatError,
    )
    envelope = parse_vault_envelope(data, keyfile=keyfile)
    aad = envelope.associated_data()
    plaintext = decrypt_vault_content(
        k_vault,
        aad,
        envelope.nonce,
        envelope.ciphertext,
        envelope.tag,
    )
    content = parse_content(
        plaintext,
        expected_vault_id=envelope.vault_id.hex(),
        expected_generation=envelope.generation,
    )
    return content


def _read_marker_best_effort(paths: VaultPaths) -> RollbackMarker | None:
    """Return a marker, treating an unauthenticated malformed marker as no claim."""
    try:
        return read_marker(paths.marker_path)
    except (MasterKeyError, OSError, ValueError):
        return None


def generate_without_vault(
    keyfile: Keyfile,
    passphrase: Passphrase,
    service: str,
    account: str,
    policy: PasswordPolicy,
) -> GeneratedPassword:
    """Generate from a manually entered profile without requiring any vault."""
    from masterkey.profiles.model import ServiceProfile

    return generate_password(
        keyfile,
        passphrase,
        ServiceProfile(service=service, account=account, policy=policy),
    )


# Public helper names are kept narrow; lock acquisition is exported for tests and the
# backup service's read-modify-write boundary.
vault_lock = acquire_vault_lock
