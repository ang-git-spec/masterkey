"""T021: best-effort rollback marker parsing, writing, and comparison."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from masterkey.errors import RollbackWarning, VaultFormatError
from masterkey.vault.marker import (
    RollbackMarker,
    marker_relation,
    parse_marker,
    read_marker,
    require_marker_confirmation,
    write_marker,
)

VAULT_ID = "00112233445566778899aabbccddeeff"
OTHER_ID = "ffeeddccbbaa99887766554433221100"


def make_marker(**overrides: object) -> RollbackMarker:
    values: dict[str, object] = {
        "marker_version": 1,
        "vault_id": VAULT_ID,
        "generation": 7,
        "updated_unix": 1764835200,
    }
    values.update(overrides)
    return RollbackMarker(**values)  # type: ignore[arg-type]


def test_marker_round_trips_with_exact_fields() -> None:
    marker = make_marker()
    assert marker.to_dict() == {
        "marker_version": 1,
        "vault_id": VAULT_ID,
        "generation": 7,
        "updated_unix": 1764835200,
    }
    assert parse_marker(marker.serialize()) == marker
    assert parse_marker(marker.serialize().decode()) == marker


def test_marker_rejects_invalid_fields() -> None:
    for overrides in (
        {"marker_version": 2},
        {"marker_version": True},
        {"vault_id": VAULT_ID.upper()},
        {"vault_id": "00"},
        {"vault_id": 1},
        {"generation": 0},
        {"generation": 2**32},
        {"generation": True},
        {"updated_unix": -1},
        {"updated_unix": True},
        {"updated_unix": "now"},
    ):
        with pytest.raises(VaultFormatError):
            make_marker(**overrides)


def test_parse_rejects_unknown_duplicate_and_malformed_markers() -> None:
    with pytest.raises(VaultFormatError):
        parse_marker(b'{"marker_version":1,"vault_id":"' + VAULT_ID.encode() + b'","generation":7,"updated_unix":1,"extra":1}')
    with pytest.raises(VaultFormatError):
        parse_marker(
            b'{"marker_version":1,"marker_version":1,"vault_id":"'
            + VAULT_ID.encode()
            + b'","generation":7,"updated_unix":1}'
        )
    for document in (b"", b"[]", b"not json", b'{"marker_version":1}'):
        with pytest.raises(VaultFormatError):
            parse_marker(document)


def test_missing_marker_reads_as_none() -> None:
    with tempfile.TemporaryDirectory() as directory:
        assert read_marker(Path(directory) / "last-seen.json") is None


def test_write_marker_is_private_and_returns_value() -> None:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "state" / "last-seen.json"
        marker = write_marker(path, vault_id=VAULT_ID, generation=7, updated_unix=5)
        assert marker == make_marker(updated_unix=5)
        assert path.read_bytes() == marker.serialize()
        assert read_marker(path) == marker
        assert (path.stat().st_mode & 0o777) == 0o600


def test_marker_relation_covers_every_case() -> None:
    marker = make_marker(generation=7)
    assert marker_relation(None, vault_id=VAULT_ID, generation=7) == "missing"
    assert marker_relation(marker, vault_id=OTHER_ID, generation=9) == "different"
    assert marker_relation(marker, vault_id=VAULT_ID, generation=6) == "older"
    assert marker_relation(marker, vault_id=VAULT_ID, generation=7) == "equal"
    assert marker_relation(marker, vault_id=VAULT_ID, generation=8) == "newer"
    assert marker_relation(
        marker, vault_id=bytes.fromhex(VAULT_ID), generation=7
    ) == "equal"


def test_rollback_confirmation_is_required_only_for_older_matching_vault() -> None:
    marker = make_marker(generation=7)
    with pytest.raises(RollbackWarning):
        require_marker_confirmation(
            marker, vault_id=VAULT_ID, generation=6, confirmed=False
        )
    assert (
        require_marker_confirmation(
            marker, vault_id=VAULT_ID, generation=6, confirmed=True
        )
        is True
    )
    for generation in (7, 8):
        assert (
            require_marker_confirmation(
                marker, vault_id=VAULT_ID, generation=generation, confirmed=False
            )
            is False
        )
    assert (
        require_marker_confirmation(
            None, vault_id=VAULT_ID, generation=1, confirmed=False
        )
        is False
    )
    assert (
        require_marker_confirmation(
            marker, vault_id=OTHER_ID, generation=1, confirmed=False
        )
        is False
    )
