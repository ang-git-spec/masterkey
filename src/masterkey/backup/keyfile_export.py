"""Exact-byte keyfile export and backup verification.

A keyfile is a secret. Export never transforms, logs, or includes it in a backup. The
written file is re-read and its structure and integrity tag are verified before success.
"""

from __future__ import annotations

import contextlib
from pathlib import Path

from masterkey.errors import AuthenticationError, KeyfileFormatError
from masterkey.keyfile.format import Keyfile
from masterkey.keyfile.service import (
    VerificationResult,
    load_keyfile,
    verify_keyfile,
)
from masterkey.secrets import Passphrase
from masterkey.vault.storage import atomic_write_file, ensure_private_directory


def export_keyfile(
    keyfile: Keyfile,
    destination: Path | str,
    *,
    passphrase: Passphrase | None = None,
) -> None:
    """Copy the exact 144 keyfile bytes to ``destination`` with mode ``0600``.

    The copy is parsed and its integrity tag is verified before success. When a
    passphrase is supplied, the passphrase binding is verified too.
    """
    if not isinstance(keyfile, Keyfile):
        raise TypeError("keyfile must be a Keyfile")
    if not isinstance(destination, Path):
        destination = Path(destination)
    ensure_private_directory(destination.parent)
    atomic_write_file(destination, keyfile.to_bytes())
    try:
        exported = load_keyfile(destination)
        if exported.to_bytes() != keyfile.to_bytes():
            raise KeyfileFormatError()
        if passphrase is not None:
            result = verify_keyfile(exported, passphrase)
            if not result.ok:
                raise AuthenticationError()
    except Exception:
        with contextlib.suppress(FileNotFoundError):
            destination.unlink()
        raise


def verify_keyfile_backup(
    path: Path | str,
    *,
    passphrase: Passphrase | None = None,
) -> VerificationResult:
    """Verify a keyfile's structure and integrity, optionally its passphrase binding."""
    if not isinstance(path, Path):
        path = Path(path)
    keyfile = load_keyfile(path)
    if passphrase is None:
        return VerificationResult(ok=True, error="none")
    return verify_keyfile(keyfile, passphrase)
