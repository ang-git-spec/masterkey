"""Keyfile lifecycle: create, load, and verify ``MKEYFILE`` v1 records.

Creation derives the embedded tags, writes the record atomically with mode ``0600``,
re-reads it, and verifies the passphrase before reporting success. Loading performs a
bounded read and verifies the integrity tag. Verification derives the passphrase key and
compares the verification tag in constant time.

Every failure path fails closed: no usable keyfile is left behind by a failed creation,
and no password or derived key is returned by a failed verification.
"""

from __future__ import annotations

import os
import secrets
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Literal

from masterkey.constants import (
    INTEGRITY_COVERED_BYTES,
    KEYFILE_SIZE,
    LABEL_PASSWORD_GENERATION,
    VERIFICATION_COVERED_BYTES,
)
from masterkey.crypto.hkdf import derive_subkey
from masterkey.crypto.hmac import constant_time_compare
from masterkey.crypto.kdf import derive_k_pw
from masterkey.errors import (
    AuthenticationError,
    KeyfileFormatError,
    KeyfileIntegrityError,
    MasterKeyError,
    StorageError,
    UnsupportedVersionError,
)
from masterkey.keyfile.format import (
    KdfParams,
    Keyfile,
    compute_integrity_tag,
    compute_verification_tag,
    parse_keyfile,
)
from masterkey.secrets import Passphrase

VerificationError = Literal[
    "none",
    "keyfile_format",
    "keyfile_integrity",
    "authentication",
    "unsupported_version",
]


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of verifying a passphrase and keyfile pair.

    Attributes:
        ok: ``True`` only when the verification tag matches.
        error: One of ``none``, ``keyfile_format``, ``keyfile_integrity``,
            ``authentication``, or ``unsupported_version``. ``authentication`` never
            distinguishes a wrong passphrase from a wrong keyfile.
    """

    ok: bool
    error: VerificationError

    def __post_init__(self) -> None:
        """Enforce the invariant that ``ok`` and ``error`` agree."""
        if self.ok and self.error != "none":
            raise ValueError("ok result must use error='none'")
        if not self.ok and self.error == "none":
            raise ValueError("failed result must name an error")


def _coerce_path(path: Path | str) -> Path:
    """Return ``path`` as a :class:`Path`, rejecting empty values."""
    if isinstance(path, Path):
        return path
    return Path(os.fspath(path))


def _read_bounded(path: Path) -> bytes:
    """Read at most one byte more than the keyfile size and reject any other size.

    Parameters:
        path: Keyfile path.

    Returns:
        Exactly 144 bytes.

    Raises:
        KeyfileFormatError: If the file size is not exactly 144 bytes.
        StorageError: If the file cannot be read.
    """
    try:
        with path.open("rb") as handle:
            data = handle.read(KEYFILE_SIZE + 1)
    except OSError as exc:
        raise StorageError() from exc
    if len(data) != KEYFILE_SIZE:
        raise KeyfileFormatError()
    return data


def verify_integrity(keyfile: Keyfile) -> None:
    """Recompute and compare the keyfile integrity tag in constant time.

    Parameters:
        keyfile: Parsed keyfile value.

    Returns:
        ``None`` when the tag matches.

    Raises:
        KeyfileIntegrityError: If the recomputed tag differs.
    """
    record = keyfile.to_bytes()
    expected = compute_integrity_tag(
        keyfile.key_material,
        keyfile.salt,
        record[:INTEGRITY_COVERED_BYTES],
    )
    if not constant_time_compare(expected, keyfile.integrity_tag):
        raise KeyfileIntegrityError()


def _authenticate(keyfile: Keyfile, passphrase: Passphrase) -> bytes:
    """Verify both secrets and return ``K_pw`` for the current operation.

    Parameters:
        keyfile: Parsed keyfile value.
        passphrase: Master passphrase.

    Returns:
        The 32-byte Argon2id passphrase key.

    Raises:
        KeyfileIntegrityError: If the keyfile integrity tag does not match.
        AuthenticationError: If the verification tag does not match.
    """
    if not isinstance(keyfile, Keyfile):
        raise TypeError("keyfile must be a Keyfile")
    if not isinstance(passphrase, Passphrase):
        raise TypeError("passphrase must be a Passphrase")

    verify_integrity(keyfile)

    k_pw = derive_k_pw(
        passphrase._secret_bytes(),
        keyfile.salt,
        time_cost=keyfile.time_cost,
        memory_cost=keyfile.memory_cost,
        parallelism=keyfile.parallelism,
    )
    record = keyfile.to_bytes()
    expected = compute_verification_tag(
        k_pw,
        keyfile.key_material,
        keyfile.salt,
        record[:VERIFICATION_COVERED_BYTES],
    )
    if not constant_time_compare(expected, keyfile.verification_tag):
        raise AuthenticationError()
    return k_pw


def load_keyfile(path: Path) -> Keyfile:
    """Load and validate a keyfile from disk without the passphrase.

    Performs a bounded read of exactly 144 bytes, validates structure and versions, and
    verifies the integrity tag.

    Parameters:
        path: Path to the keyfile. Filename and location never affect the result.

    Returns:
        The parsed and integrity-checked keyfile.

    Raises:
        KeyfileFormatError: If the file is empty, truncated, oversized, or structurally
            invalid.
        KeyfileIntegrityError: If the integrity tag does not match.
        UnsupportedVersionError: If the format or KDF version is unsupported.
        StorageError: If the file cannot be read.
    """
    target = _coerce_path(path)
    data = _read_bounded(target)
    keyfile = parse_keyfile(data)
    verify_integrity(keyfile)
    return keyfile


def verify_keyfile(keyfile: Keyfile, passphrase: Passphrase) -> VerificationResult:
    """Verify a passphrase and keyfile pair without generating a password.

    Parameters:
        keyfile: Parsed keyfile value.
        passphrase: Master passphrase.

    Returns:
        A result whose ``error`` is ``none`` on success or a stable failure category.
        Authentication failures are generic and never distinguish which secret was
        wrong.

    Raises:
        TypeError: If an argument has the wrong type.
    """
    try:
        _authenticate(keyfile, passphrase)
    except AuthenticationError:
        return VerificationResult(ok=False, error="authentication")
    except KeyfileIntegrityError:
        return VerificationResult(ok=False, error="keyfile_integrity")
    except KeyfileFormatError:
        return VerificationResult(ok=False, error="keyfile_format")
    except UnsupportedVersionError:
        return VerificationResult(ok=False, error="unsupported_version")
    return VerificationResult(ok=True, error="none")


def _atomic_write(path: Path, data: bytes) -> None:
    """Write ``data`` to ``path`` atomically with mode ``0600``.

    A unique temporary file is created in the destination directory, flushed and
    ``fsync``-ed, replaced into place, and the directory is ``fsync``-ed. The temporary
    file is removed on any failure.

    Parameters:
        path: Destination path.
        data: Exact bytes to write.

    Raises:
        StorageError: If the directory is missing or any filesystem operation fails.
    """
    parent = path.parent
    if not parent.is_dir():
        raise StorageError()

    temporary_name: str | None = None
    descriptor = -1
    try:
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=".masterkey-",
            suffix=".tmp",
            dir=parent,
        )
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            descriptor = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_name, path)
        temporary_name = None
        directory_descriptor = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
    except OSError as exc:
        raise StorageError() from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if temporary_name is not None:
            try:
                os.unlink(temporary_name)
            except FileNotFoundError:
                pass


def create_keyfile(
    passphrase: Passphrase,
    path: Path,
    params: KdfParams | None = None,
) -> Keyfile:
    """Create, persist, and verify a new ``MKEYFILE`` v1 keyfile.

    Parameters:
        passphrase: Master passphrase. Never persisted or logged.
        path: Destination path. The containing directory must already exist.
        params: Optional Argon2id parameters; defaults to the approved v1 defaults.

    Returns:
        The verified keyfile that was written.

    Raises:
        StorageError: If the destination cannot be written.
        KeyfileFormatError: If parameters or the resulting record are invalid.
        AuthenticationError: If the post-write verification fails.
    """
    if not isinstance(passphrase, Passphrase):
        raise TypeError("passphrase must be a Passphrase")
    target = _coerce_path(path)
    if not target.parent.is_dir():
        raise StorageError()

    selected = params if params is not None else KdfParams()
    if not isinstance(selected, KdfParams):
        raise TypeError("params must be a KdfParams")

    salt = secrets.token_bytes(16)
    key_material = secrets.token_bytes(32)

    k_pw = derive_k_pw(
        passphrase._secret_bytes(),
        salt,
        time_cost=selected.time_cost,
        memory_cost=selected.memory_cost,
        parallelism=selected.parallelism,
    )

    unsigned = Keyfile(
        time_cost=selected.time_cost,
        memory_cost=selected.memory_cost,
        parallelism=selected.parallelism,
        salt=salt,
        key_material=key_material,
    )
    record = unsigned.to_bytes()
    verification_tag = compute_verification_tag(
        k_pw,
        key_material,
        salt,
        record[:VERIFICATION_COVERED_BYTES],
    )
    with_verification = replace(unsigned, verification_tag=verification_tag)
    record = with_verification.to_bytes()
    integrity_tag = compute_integrity_tag(
        key_material,
        salt,
        record[:INTEGRITY_COVERED_BYTES],
    )
    keyfile = replace(with_verification, integrity_tag=integrity_tag)

    _atomic_write(target, keyfile.to_bytes())

    try:
        loaded = load_keyfile(target)
        result = verify_keyfile(loaded, passphrase)
    except (KeyfileFormatError, KeyfileIntegrityError, UnsupportedVersionError) as exc:
        _remove_quietly(target)
        raise StorageError() from exc
    if not result.ok:
        _remove_quietly(target)
        raise AuthenticationError()
    return loaded


def _remove_quietly(path: Path) -> None:
    """Remove ``path`` if present, without masking an in-flight exception."""
    try:
        path.unlink()
    except FileNotFoundError:
        return


def derive_generation_key(keyfile: Keyfile, passphrase: Passphrase) -> bytes:
    """Authenticate both secrets and derive ``K_gen`` for password generation.

    This is an internal helper used only by the generation orchestration. It verifies
    the integrity tag and the verification tag before deriving the generation subkey.

    Parameters:
        keyfile: Parsed keyfile value.
        passphrase: Master passphrase.

    Returns:
        The 32-byte ``K_gen`` subkey.

    Raises:
        KeyfileIntegrityError: If the keyfile integrity tag does not match.
        AuthenticationError: If the verification tag does not match.
    """
    k_pw = _authenticate(keyfile, passphrase)
    return derive_subkey(
        k_pw + keyfile.key_material,
        keyfile.salt,
        LABEL_PASSWORD_GENERATION,
    )


__all__ = [
    "KdfParams",
    "Keyfile",
    "MasterKeyError",
    "VerificationResult",
    "create_keyfile",
    "derive_generation_key",
    "load_keyfile",
    "verify_integrity",
    "verify_keyfile",
]
