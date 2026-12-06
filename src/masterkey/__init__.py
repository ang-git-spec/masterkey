"""MasterKey deterministic password-generation core.

The package is local-first and offline. Importing it does not read the user's home
directory, create files, start threads, or open network connections. The only public
generation entry point is :func:`generate_password`; no function that generates a
password from raw ``K_gen`` is exported.
"""

from __future__ import annotations

from masterkey.backup import (
    BackupInfo,
    create_backup,
    export_keyfile,
    restore_backup,
    verify_backup,
    verify_keyfile_backup,
)
from masterkey.errors import (
    AuthenticationError,
    BackupAuthenticationError,
    BackupContentError,
    BackupFormatError,
    ConfirmationRequiredError,
    IdentifierError,
    InternalStreamError,
    KeyfileFormatError,
    KeyfileIntegrityError,
    MasterKeyError,
    PassphraseError,
    PolicyError,
    RollbackWarning,
    StorageError,
    UnsupportedVersionError,
    VaultAuthenticationError,
    VaultContentError,
    VaultFormatError,
)
from masterkey.generation.generator import GeneratedPassword, generate_password
from masterkey.identity.canonicalize import canonicalize_account, canonicalize_service
from masterkey.keyfile.format import KdfParams, Keyfile, VerificationRecord
from masterkey.keyfile.service import (
    VerificationResult,
    create_keyfile,
    load_keyfile,
    verify_keyfile,
)
from masterkey.policy.encoding import encode_policy
from masterkey.policy.model import PasswordPolicy
from masterkey.policy.validation import validate_policy
from masterkey.profiles.model import ServiceProfile
from masterkey.profiles.versioning import (
    ProfileChange,
    apply_profile_change,
    plan_profile_change,
)
from masterkey.secrets import Passphrase, PassphraseWarning, assess_passphrase
from masterkey.vault import (
    HistorySnapshot,
    MigrationPlan,
    PolicyRecord,
    Preferences,
    RollbackMarker,
    StoredProfile,
    VaultContent,
    VaultPaths,
    VaultSession,
    migrate_vault,
    plan_migration,
)
from masterkey.versioning import (
    AlgorithmVersion,
    KeyfileFormatVersion,
    ensure_algorithm_version,
    ensure_keyfile_format_version,
)

__all__ = [
    "AlgorithmVersion",
    "AuthenticationError",
    "BackupAuthenticationError",
    "BackupContentError",
    "BackupFormatError",
    "BackupInfo",
    "ConfirmationRequiredError",
    "GeneratedPassword",
    "HistorySnapshot",
    "IdentifierError",
    "InternalStreamError",
    "KdfParams",
    "Keyfile",
    "KeyfileFormatError",
    "KeyfileFormatVersion",
    "KeyfileIntegrityError",
    "MasterKeyError",
    "MigrationPlan",
    "Passphrase",
    "PassphraseError",
    "PassphraseWarning",
    "PasswordPolicy",
    "PolicyError",
    "PolicyRecord",
    "Preferences",
    "ProfileChange",
    "RollbackMarker",
    "RollbackWarning",
    "ServiceProfile",
    "StorageError",
    "StoredProfile",
    "UnsupportedVersionError",
    "VaultAuthenticationError",
    "VaultContent",
    "VaultContentError",
    "VaultFormatError",
    "VaultPaths",
    "VaultSession",
    "VerificationRecord",
    "VerificationResult",
    "apply_profile_change",
    "assess_passphrase",
    "canonicalize_account",
    "canonicalize_service",
    "create_backup",
    "create_keyfile",
    "encode_policy",
    "ensure_algorithm_version",
    "ensure_keyfile_format_version",
    "export_keyfile",
    "generate_password",
    "load_keyfile",
    "migrate_vault",
    "plan_migration",
    "plan_profile_change",
    "restore_backup",
    "validate_policy",
    "verify_backup",
    "verify_keyfile",
    "verify_keyfile_backup",
]
