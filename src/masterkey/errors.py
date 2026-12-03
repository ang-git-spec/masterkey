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
CODE_PASSPHRASE_INVALID: Final[str] = "PASSPHRASE_INVALID"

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
    """Raised when a keyfile cannot be read or written safely."""

    default_code = CODE_STORAGE_ERROR
    default_message = "The keyfile could not be saved."


class ConfirmationRequiredError(MasterKeyError):
    """Raised when a derivation-relevant profile change is not confirmed."""

    default_code = CODE_PROFILE_CONFIRMATION_REQUIRED
    default_message = "This change requires explicit confirmation."


class InternalStreamError(MasterKeyError):
    """Raised when the generation stream reaches an impossible internal state."""

    default_code = CODE_INTERNAL_STREAM_ERROR
    default_message = "The password could not be generated."
