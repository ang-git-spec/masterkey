"""Best-effort rollback marker read/write and comparison helpers.

The marker is not authenticated and can be altered or deleted by a local attacker. It
is used only to warn when a vault generation is older than the last accepted generation
for the same vault identity. It is not rollback protection.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from masterkey.constants import (
    GENERATION_MIN,
    MAX_GENERATION,
    ROLLBACK_MARKER_VERSION,
)
from masterkey.errors import RollbackWarning, VaultFormatError
from masterkey.vault import json_strict
from masterkey.vault.storage import atomic_write_file, ensure_private_directory

_MARKER_FIELDS = ("marker_version", "vault_id", "generation", "updated_unix")

MarkerRelation = Literal["missing", "different", "older", "equal", "newer"]


@dataclass(frozen=True)
class RollbackMarker:
    """A validated local record of the last accepted vault state."""

    marker_version: int
    vault_id: str
    generation: int
    updated_unix: int

    def __post_init__(self) -> None:
        """Validate every marker field."""
        if (
            not isinstance(self.marker_version, int)
            or isinstance(self.marker_version, bool)
            or self.marker_version != ROLLBACK_MARKER_VERSION
        ):
            raise VaultFormatError()
        if (
            not isinstance(self.vault_id, str)
            or len(self.vault_id) != 32
            or any(char not in "0123456789abcdef" for char in self.vault_id)
        ):
            raise VaultFormatError()
        if (
            not isinstance(self.generation, int)
            or isinstance(self.generation, bool)
            or not (GENERATION_MIN <= self.generation <= MAX_GENERATION)
        ):
            raise VaultFormatError()
        if (
            not isinstance(self.updated_unix, int)
            or isinstance(self.updated_unix, bool)
            or self.updated_unix < 0
        ):
            raise VaultFormatError()

    def to_dict(self) -> dict[str, Any]:
        """Return the strict JSON object representation."""
        return {
            "marker_version": self.marker_version,
            "vault_id": self.vault_id,
            "generation": self.generation,
            "updated_unix": self.updated_unix,
        }

    def serialize(self) -> bytes:
        """Serialize the marker as strict UTF-8 JSON."""
        return json_strict.serialize_strict(self.to_dict())


def parse_marker(data: bytes | str) -> RollbackMarker:
    """Parse and validate a rollback marker."""
    try:
        raw = json_strict.parse_strict(data, max_bytes=4096)
        obj = json_strict.require_object(raw, where="rollback marker")
        json_strict.require_exact_keys(obj, _MARKER_FIELDS, where="rollback marker")
        return RollbackMarker(
            marker_version=json_strict.require_int(
                obj["marker_version"], where="marker_version"
            ),
            vault_id=json_strict.require_str(obj["vault_id"], where="vault_id"),
            generation=json_strict.require_int(
                obj["generation"], where="generation"
            ),
            updated_unix=json_strict.require_int(
                obj["updated_unix"], where="updated_unix"
            ),
        )
    except VaultFormatError:
        raise
    except (json_strict.StrictJSONError, ValueError, TypeError) as exc:
        raise VaultFormatError() from exc


def read_marker(path: Path) -> RollbackMarker | None:
    """Read a marker, returning ``None`` only when the file does not exist."""
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise VaultFormatError() from exc
    return parse_marker(data)


def write_marker(
    path: Path,
    *,
    vault_id: str,
    generation: int,
    updated_unix: int | None = None,
) -> RollbackMarker:
    """Atomically write the marker with mode ``0600``."""
    timestamp = int(time.time()) if updated_unix is None else updated_unix
    marker = RollbackMarker(
        marker_version=ROLLBACK_MARKER_VERSION,
        vault_id=vault_id,
        generation=generation,
        updated_unix=timestamp,
    )
    ensure_private_directory(path.parent)
    atomic_write_file(path, marker.serialize())
    return marker


def marker_relation(
    marker: RollbackMarker | None,
    *,
    vault_id: str | bytes,
    generation: int,
) -> MarkerRelation:
    """Classify the marker against a candidate vault state."""
    if marker is None:
        return "missing"
    identifier = vault_id.hex() if isinstance(vault_id, bytes) else vault_id
    if marker.vault_id != identifier:
        return "different"
    if generation < marker.generation:
        return "older"
    if generation == marker.generation:
        return "equal"
    return "newer"


def require_marker_confirmation(
    marker: RollbackMarker | None,
    *,
    vault_id: str | bytes,
    generation: int,
    confirmed: bool,
) -> bool:
    """Raise :class:`RollbackWarning` for an unconfirmed older generation.

    Returns ``True`` when a warning was required (and confirmation was supplied).
    Missing or different-identity markers make no rollback claim.
    """
    relation = marker_relation(marker, vault_id=vault_id, generation=generation)
    if relation != "older":
        return False
    if not confirmed:
        raise RollbackWarning()
    return True
