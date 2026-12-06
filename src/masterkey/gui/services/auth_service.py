"""Authentication adapter for the GUI (two-secret model)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from masterkey.keyfile.format import Keyfile
from masterkey.keyfile.service import VerificationResult, load_keyfile, verify_keyfile
from masterkey.secrets import Passphrase


@dataclass(frozen=True)
class AuthResult:
    """Outcome of a GUI authentication attempt.

    Attributes:
        ok: ``True`` only when both secrets verify.
        message: Non-secret user-facing message.
        keyfile: The verified keyfile when successful.
        verification: The underlying keyfile verification result.
    """

    ok: bool
    message: str
    keyfile: Keyfile | None = None
    verification: VerificationResult | None = None


def load_verified_keyfile(path: Path) -> Keyfile:
    """Load and integrity-check a keyfile (no passphrase verification)."""
    return load_keyfile(Path(path))


def verify(keyfile: Keyfile, passphrase: Passphrase) -> AuthResult:
    """Verify passphrase+keyfile without returning secrets."""
    result = verify_keyfile(keyfile, passphrase)
    if result.ok:
        return AuthResult(
            ok=True, message="Authentication successful.", keyfile=keyfile, verification=result
        )
    if result.error == "authentication":
        msg = "Authentication failed. The passphrase, keyfile, or both are incorrect."
    elif result.error == "keyfile_integrity":
        msg = "Keyfile integrity check failed. The keyfile is corrupted or tampered."
    elif result.error == "keyfile_format":
        msg = "Keyfile format is invalid."
    elif result.error == "unsupported_version":
        msg = "Keyfile version is not supported."
    else:
        msg = "Authentication failed."
    return AuthResult(ok=False, message=msg, keyfile=None, verification=result)
