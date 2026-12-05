"""Explicit version planning and migration boundaries.

Only the approved v1 identifiers are accepted by production readers. Unknown versions
and downgrades are refused. The infrastructure is explicit so a future supported older
artifact can be transformed in memory and retained as a pre-migration copy; no
pre-release on-disk format is promised or accepted here.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal

from masterkey.constants import (
    BACKUP_ENVELOPE_VERSION,
    BACKUP_MAX_FILE_BYTES,
    VAULT_ENVELOPE_VERSION,
    VAULT_MAX_FILE_BYTES,
)
from masterkey.errors import (
    CODE_MIGRATION_DOWNGRADE,
    StorageError,
    UnsupportedVersionError,
)
from masterkey.keyfile.format import Keyfile
from masterkey.secrets import Passphrase
from masterkey.vault import json_strict
from masterkey.vault.content import VaultContent
from masterkey.vault.storage import VaultPaths, read_bounded

ArtifactKind = Literal["vault", "backup"]

# Approved production registry. A future release adds a reviewed entry here together
# with vectors and an in-memory transform; v1 has no older production format.
_MIGRATIONS: dict[tuple[ArtifactKind, int], int] = {
    ("vault", VAULT_ENVELOPE_VERSION): VAULT_ENVELOPE_VERSION,
    ("backup", BACKUP_ENVELOPE_VERSION): BACKUP_ENVELOPE_VERSION,
}

TEST_ONLY_LEGACY_VERSIONS: frozenset[int] = frozenset()
"""No pre-release fixture is accepted by the production reader."""


@dataclass(frozen=True)
class MigrationPlan:
    """A validated explicit migration plan."""

    artifact_kind: ArtifactKind
    from_version: int
    to_version: int
    requires_confirmation: bool


def _read_version(path: Path, artifact_kind: ArtifactKind) -> int:
    """Read only the envelope version with strict bounded parsing."""
    maximum = VAULT_MAX_FILE_BYTES if artifact_kind == "vault" else BACKUP_MAX_FILE_BYTES
    if not path.is_file():
        raise StorageError()
    data = read_bounded(path, maximum, error_type=UnsupportedVersionError)
    try:
        raw = json_strict.parse_strict(data, max_bytes=maximum)
        obj = json_strict.require_object(raw, where="artifact")
        return json_strict.require_int(obj.get("envelope_version"), where="envelope_version")
    except (json_strict.StrictJSONError, TypeError, ValueError) as exc:
        raise UnsupportedVersionError() from exc


def plan_migration(artifact_path: Path | str, *, artifact_kind: ArtifactKind) -> MigrationPlan:
    """Plan an explicit migration using only the approved version registry."""
    if artifact_kind not in ("vault", "backup"):
        raise ValueError("artifact_kind must be 'vault' or 'backup'")
    if not isinstance(artifact_path, Path):
        artifact_path = Path(artifact_path)
    from_version = _read_version(artifact_path, artifact_kind)
    if (artifact_kind, from_version) not in _MIGRATIONS:
        raise UnsupportedVersionError()
    to_version = _MIGRATIONS[(artifact_kind, from_version)]
    if to_version < from_version:
        raise UnsupportedVersionError(
            code=CODE_MIGRATION_DOWNGRADE,
            message="Downgrading an artifact is not supported.",
        )
    return MigrationPlan(
        artifact_kind=artifact_kind,
        from_version=from_version,
        to_version=to_version,
        requires_confirmation=from_version != to_version,
    )


def migrate_vault(
    paths: VaultPaths,
    keyfile: Keyfile,
    passphrase: Passphrase,
    *,
    confirmed: bool = False,
    now: datetime | None = None,
) -> VaultContent:
    """Perform an explicit migration of the live vault.

    v1 is the only production format, so a v1 artifact is validated and returned without
    rewriting. A future older production version must be added to the reviewed registry
    and transformed in memory before this function writes anything.
    """
    from masterkey.vault.service import VaultSession

    plan = plan_migration(paths.vault_path, artifact_kind="vault")
    if plan.requires_confirmation and not confirmed:
        from masterkey.errors import ConfirmationRequiredError

        raise ConfirmationRequiredError()
    session = VaultSession.unlock(paths, keyfile, passphrase, now=now)
    try:
        return session.content
    finally:
        session.lock()
