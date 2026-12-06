"""Typed error taxonomy with stable codes and fixed, non-secret messages.

Every exception carries a stable ``code`` for programmatic handling and a fixed
``user_message`` safe for display. Exceptions never accept or interpolate passphrases,
key material, derived keys, generated passwords, nonces, or offsets, so no code path can
leak a secret through an error message. All failures are fail-closed: callers receive no
password and no partial secret output.
"""

from __future__ import annotations

from typing import Final

# ---------------------------------------------------------------------------
# Stable error codes
# ---------------------------------------------------------------------------

CODE_ID_EMPTY: Final[str] = "ID_EMPTY"
CODE_ID_TOO_LONG: Final[str] = "ID_TOO_LONG"
CODE_ID_CONTROL: Final[str] = "ID_CONTROL"

CODE_POLICY_TYPE: Final[str] = "POLICY_TYPE"
CODE_POLICY_LENGTH: Final[str] = "POLICY_LENGTH"
CODE_POLICY_SYMBOL_SET: Final[str] = "POLICY_SYMBOL_SET"
CODE_POLICY_NO_CATEGORY: Final[str] = "POLICY_NO_CATEGORY"
CODE_POLICY_MIN_NEGATIVE: Final[str] = "POLICY_MIN_NEGATIVE"
CODE_POLICY_MIN_RANGE: Final[str] = "POLICY_MIN_RANGE"
CODE_POLICY_DISABLED_MIN: Final[str] = "POLICY_DISABLED_MIN"
CODE_POLICY_MIN_SUM: Final[str] = "POLICY_MIN_SUM"
CODE_POLICY_TOO_MANY_EXCLUSIONS: Final[str] = "POLICY_TOO_MANY_EXCLUSIONS"
CODE_POLICY_INVALID_CODEPOINT: Final[str] = "POLICY_INVALID_CODEPOINT"
CODE_POLICY_EMPTY_CATEGORY: Final[str] = "POLICY_EMPTY_CATEGORY"
CODE_POLICY_MIN_AVAILABLE: Final[str] = "POLICY_MIN_AVAILABLE"

CODE_UNSUPPORTED_ALGORITHM: Final[str] = "UNSUPPORTED_ALGORITHM"
CODE_UNSUPPORTED_KEYFILE_VERSION: Final[str] = "UNSUPPORTED_KEYFILE_VERSION"
CODE_UNSUPPORTED_UNICODE: Final[str] = "UNSUPPORTED_UNICODE"

CODE_AUTHENTICATION_FAILED: Final[str] = "AUTHENTICATION_FAILED"
CODE_KEYFILE_FORMAT: Final[str] = "KEYFILE_FORMAT"
CODE_KEYFILE_INTEGRITY: Final[str] = "KEYFILE_INTEGRITY"
CODE_STORAGE_ERROR: Final[str] = "STORAGE_ERROR"
CODE_PROFILE_CONFIRMATION_REQUIRED: Final[str] = "PROFILE_CONFIRMATION_REQUIRED"
CODE_INTERNAL_STREAM_ERROR: Final[str] = "INTERNAL_STREAM_ERROR"
CODE_PASSPHRASE_INVALID: Final[str] = "PASSPHRASE_INVALID"  # noqa: S105 - error code, not a credential

# Feature 002 codes
CODE_VAULT_FORMAT: Final[str] = "VAULT_FORMAT"
CODE_VAULT_AUTHENTICATION: Final[str] = "VAULT_AUTHENTICATION"
CODE_VAULT_CONTENT: Final[str] = "VAULT_CONTENT"
CODE_ROLLBACK_WARNING: Final[str] = "ROLLBACK_WARNING"
CODE_BACKUP_FORMAT: Final[str] = "BACKUP_FORMAT"
CODE_BACKUP_AUTHENTICATION: Final[str] = "BACKUP_AUTHENTICATION"
CODE_BACKUP_CONTENT: Final[str] = "BACKUP_CONTENT"
CODE_VAULT_IN_USE: Final[str] = "VAULT_IN_USE"
CODE_VAULT_UNAVAILABLE: Final[str] = "VAULT_UNAVAILABLE"
CODE_VAULT_ALREADY_EXISTS: Final[str] = "VAULT_ALREADY_EXISTS"
CODE_NONCE_FAILURE: Final[str] = "NONCE_FAILURE"
CODE_MIGRATION_DOWNGRADE: Final[str] = "MIGRATION_DOWNGRADE"
CODE_UNSUPPORTED_VAULT_VERSION: Final[str] = "UNSUPPORTED_VAULT_VERSION"
CODE_UNSUPPORTED_CONTENT_VERSION: Final[str] = "UNSUPPORTED_CONTENT_VERSION"
CODE_UNSUPPORTED_BACKUP_VERSION: Final[str] = "UNSUPPORTED_BACKUP_VERSION"
CODE_BACKUP_LIMIT: Final[str] = "BACKUP_LIMIT"

POLICY_MESSAGES: Final[dict[str, str]] = {
    CODE_POLICY_TYPE: "The password policy is not valid.",
    CODE_POLICY_LENGTH: "Choose a length between 8 and 128.",
    CODE_POLICY_SYMBOL_SET: "This symbol set is not supported by this release.",
    CODE_POLICY_NO_CATEGORY: "Enable at least one character type.",
    CODE_POLICY_MIN_NEGATIVE: "Minimum counts cannot be negative.",
    CODE_POLICY_MIN_RANGE: "A minimum count is outside the supported range.",
    CODE_POLICY_DISABLED_MIN: "Set the minimum to zero or enable the character type.",
    CODE_POLICY_MIN_SUM: "The minimum counts do not fit in the chosen length.",
    CODE_POLICY_TOO_MANY_EXCLUSIONS: "Too many excluded characters.",
    CODE_POLICY_INVALID_CODEPOINT: "An excluded character is not supported.",
    CODE_POLICY_EMPTY_CATEGORY: "Exclusions remove every character from an enabled type.",
    CODE_POLICY_MIN_AVAILABLE: "Too many characters are excluded for this minimum.",
}

IDENTIFIER_MESSAGES: Final[dict[str, str]] = {
    CODE_ID_EMPTY: "Enter a service and account name.",
    CODE_ID_TOO_LONG: "This name is too long.",
    CODE_ID_CONTROL: "Remove control characters from the name.",
}


class MasterKeyError(Exception):
    """Base class for all MasterKey failures.

    Parameters:
        code: Optional stable error code; defaults to the subclass default.
        message: Optional fixed user-facing message; must never contain a secret.

    Attributes:
        code: Stable machine-readable error code.
        user_message: Fixed, non-secret message safe to display.

    Security:
        Callers MUST NOT pass passphrases, key material, derived keys, generated
        passwords, or other secret values as ``message``.
    """

    default_code: str = "MASTERKEY_ERROR"
    default_message: str = "The operation failed."

    def __init__(self, code: str | None = None, message: str | None = None) -> None:
        """Initialize the error with an optional stable code and fixed message.

        Parameters:
            code: Stable machine-readable error code; defaults to ``default_code``.
            message: Fixed user-facing message; defaults to ``default_message``.
        """
        self.code = code if code is not None else self.default_code
        self.user_message = message if message is not None else self.default_message
        super().__init__(self.user_message)

    def __str__(self) -> str:
        """Return only the fixed user-facing message."""
        return self.user_message


class PassphraseError(MasterKeyError):
    """Raised when a master passphrase violates the approved bounds."""

    default_code = CODE_PASSPHRASE_INVALID
    default_message = "The passphrase must be 12 to 1024 characters and at most 4096 bytes."


class IdentifierError(MasterKeyError):
    """Raised when a service or account identifier is invalid.

    Parameters:
        code: One of ``ID_EMPTY``, ``ID_TOO_LONG``, or ``ID_CONTROL``.
    """

    default_code = CODE_ID_EMPTY
    default_message = IDENTIFIER_MESSAGES[CODE_ID_EMPTY]

    def __init__(self, code: str) -> None:
        """Initialize the error from a known identifier error code.

        Parameters:
            code: One of the codes in ``IDENTIFIER_MESSAGES``.

        Raises:
            ValueError: If ``code`` is not a known identifier error code.
        """
        if code not in IDENTIFIER_MESSAGES:
            raise ValueError("unknown identifier error code")
        super().__init__(code=code, message=IDENTIFIER_MESSAGES[code])


class PolicyError(MasterKeyError):
    """Raised when a password policy violates a documented rule.

    Parameters:
        code: A stable policy error code from :data:`POLICY_MESSAGES`.
    """

    default_code = CODE_POLICY_TYPE
    default_message = POLICY_MESSAGES[CODE_POLICY_TYPE]

    def __init__(self, code: str) -> None:
        """Initialize the error from a known policy error code.

        Parameters:
            code: One of the codes in ``POLICY_MESSAGES``.

        Raises:
            ValueError: If ``code`` is not a known policy error code.
        """
        if code not in POLICY_MESSAGES:
            raise ValueError("unknown policy error code")
        super().__init__(code=code, message=POLICY_MESSAGES[code])


class KeyfileFormatError(MasterKeyError):
    """Raised when a keyfile is not a structurally valid ``MKEYFILE`` v1 record."""

    default_code = CODE_KEYFILE_FORMAT
    default_message = "This is not a supported MasterKey keyfile."


class KeyfileIntegrityError(MasterKeyError):
    """Raised when the keyfile integrity tag does not match."""

    default_code = CODE_KEYFILE_INTEGRITY
    default_message = "The keyfile is damaged or has been modified."


class AuthenticationError(MasterKeyError):
    """Raised when the passphrase and keyfile do not form a valid pair.

    The message never distinguishes a wrong passphrase from a wrong keyfile.
    """

    default_code = CODE_AUTHENTICATION_FAILED
    default_message = "Authentication failed. The passphrase or keyfile is incorrect."


class UnsupportedVersionError(MasterKeyError):
    """Raised when an algorithm, keyfile, or Unicode version is not supported."""

    default_code = CODE_UNSUPPORTED_ALGORITHM
    default_message = "This version is not supported by this release."


class StorageError(MasterKeyError):
    """Raised when a local artifact cannot be read or written safely."""

    default_code = CODE_STORAGE_ERROR
    default_message = "The local data could not be stored or read safely."


class VaultFormatError(MasterKeyError):
    """Raised when a vault envelope is malformed or bound to another keyfile."""

    default_code = CODE_VAULT_FORMAT
    default_message = "This vault file is not valid or is not supported."


class VaultAuthenticationError(MasterKeyError):
    """Raised when vault AEAD verification fails.

    The fixed message never distinguishes a wrong passphrase, a wrong keyfile,
    tampering, or corruption.
    """

    default_code = CODE_VAULT_AUTHENTICATION
    default_message = (
        "The vault could not be opened. The passphrase, keyfile, or vault is incorrect."
    )


class VaultContentError(MasterKeyError):
    """Raised when decrypted vault content violates its schema or consistency rules."""

    default_code = CODE_VAULT_CONTENT
    default_message = "The vault contents are damaged."


class RollbackWarning(MasterKeyError):  # noqa: N818 - public API name; renaming breaks contracts
    """Raised when a vault is older than the last generation recorded locally.

    This is a best-effort warning only. The unauthenticated marker does not provide
    rollback protection.
    """

    default_code = CODE_ROLLBACK_WARNING
    default_message = "This vault appears older than the last version used. Continue?"


class BackupFormatError(MasterKeyError):
    """Raised when a backup envelope is malformed or bound to another keyfile."""

    default_code = CODE_BACKUP_FORMAT
    default_message = "This backup file is not valid or is not supported."


class BackupAuthenticationError(MasterKeyError):
    """Raised when backup AEAD verification fails.

    The fixed message never distinguishes a wrong passphrase, a wrong keyfile,
    tampering, or corruption.
    """

    default_code = CODE_BACKUP_AUTHENTICATION
    default_message = (
        "The backup could not be opened. The passphrase, keyfile, or backup is incorrect."
    )


class BackupContentError(MasterKeyError):
    """Raised when decrypted backup content violates its schema or source metadata."""

    default_code = CODE_BACKUP_CONTENT
    default_message = "The backup contents are damaged."


class NonceError(MasterKeyError):
    """Raised when a safe fresh nonce cannot be produced or would be reused."""

    default_code = CODE_NONCE_FAILURE
    default_message = "Encryption could not be completed safely."


class ConfirmationRequiredError(MasterKeyError):
    """Raised when a derivation-relevant profile change is not confirmed."""

    default_code = CODE_PROFILE_CONFIRMATION_REQUIRED
    default_message = "This change requires explicit confirmation."


class InternalStreamError(MasterKeyError):
    """Raised when the generation stream reaches an impossible internal state."""

    default_code = CODE_INTERNAL_STREAM_ERROR
    default_message = "The password could not be generated."
