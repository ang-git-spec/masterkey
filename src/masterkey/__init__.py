"""MasterKey deterministic password-generation core.

The package is local-first and offline. Importing it does not read the user's home
directory, create files, start threads, or open network connections. The only public
generation entry point is :func:`generate_password`; no function that generates a
password from raw ``K_gen`` is exported.
"""

from __future__ import annotations

from masterkey.errors import (
    AuthenticationError,
    ConfirmationRequiredError,
    IdentifierError,
    InternalStreamError,
    KeyfileFormatError,
    KeyfileIntegrityError,
    MasterKeyError,
    PassphraseError,
    PolicyError,
    StorageError,
    UnsupportedVersionError,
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
from masterkey.versioning import (
    AlgorithmVersion,
    KeyfileFormatVersion,
    ensure_algorithm_version,
    ensure_keyfile_format_version,
)

__all__ = [
    "AlgorithmVersion",
    "AuthenticationError",
    "ConfirmationRequiredError",
    "GeneratedPassword",
    "IdentifierError",
    "InternalStreamError",
    "KdfParams",
    "Keyfile",
    "KeyfileFormatError",
    "KeyfileFormatVersion",
    "KeyfileIntegrityError",
    "MasterKeyError",
    "Passphrase",
    "PassphraseError",
    "PassphraseWarning",
    "PasswordPolicy",
    "PolicyError",
    "ProfileChange",
    "ServiceProfile",
    "StorageError",
    "UnsupportedVersionError",
    "VerificationRecord",
    "VerificationResult",
    "apply_profile_change",
    "assess_passphrase",
    "canonicalize_account",
    "canonicalize_service",
    "create_keyfile",
    "encode_policy",
    "ensure_algorithm_version",
    "ensure_keyfile_format_version",
    "generate_password",
    "load_keyfile",
    "plan_profile_change",
    "validate_policy",
    "verify_keyfile",
]
