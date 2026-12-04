"""T015: vault content, profile, history, policy, preference, and limit validation."""

from __future__ import annotations

import json
import uuid
from unittest.mock import patch

import pytest

from masterkey.constants import (
    CATEGORY_ORDER,
    MAX_BACKUP_COUNTER,
    MAX_GENERATION,
    MAX_PROFILE_HISTORY,
    MAX_PROFILES,
)
from masterkey.errors import (
    IdentifierError,
    PolicyError,
    UnsupportedVersionError,
    VaultContentError,
)
from masterkey.policy.model import PasswordPolicy
from masterkey.vault import json_strict
from masterkey.vault.content import (
    HistorySnapshot,
    PolicyRecord,
    Preferences,
    StoredProfile,
    VaultContent,
    content_to_dict,
    format_timestamp,
    increment_content_for_write,
    parse_content,
    serialize_content,
)

CREATED = "2026-12-01T09:00:00Z"
UPDATED = "2026-12-02T10:00:00Z"


def policy_record() -> PolicyRecord:
    return PolicyRecord.from_policy(PasswordPolicy())


def profile(
    *,
    profile_id: str | None = None,
    profile_version: int = 1,
    created_at: str = CREATED,
    updated_at: str = UPDATED,
    history: tuple[HistorySnapshot, ...] = (),
    service: str = "Example Mail",
    account: str = "alice@example.invalid",
    policy: PolicyRecord | None = None,
    algorithm_version: int = 1,
) -> StoredProfile:
    return StoredProfile(
        profile_id=profile_id or str(uuid.uuid4()),
        service=service,
        account=account,
        policy=policy or policy_record(),
        algorithm_version=algorithm_version,
        profile_version=profile_version,
        created_at=created_at,
        updated_at=updated_at,
        history=history,
    )


def content(**overrides: object) -> VaultContent:
    values: dict[str, object] = {
        "content_version": 1,
        "vault_id": "00112233445566778899aabbccddeeff",
        "generation": 1,
        "backup_counter": 0,
        "created_at": CREATED,
        "updated_at": UPDATED,
        "profiles": (),
        "preferences": Preferences(),
    }
    values.update(overrides)
    return VaultContent(**values)  # type: ignore[arg-type]


def test_valid_content_round_trips_canonically() -> None:
    stored = profile()
    value = content(profiles=(stored,))
    plaintext = serialize_content(value)
    assert plaintext == json_strict.serialize_strict(content_to_dict(value))
    parsed = parse_content(
        plaintext,
        expected_vault_id=value.vault_id,
        expected_generation=value.generation,
    )
    assert parsed == value
    assert set(json.loads(plaintext)) == {
        "content_version",
        "vault_id",
        "generation",
        "backup_counter",
        "created_at",
        "updated_at",
        "profiles",
        "preferences",
    }


def test_unsupported_content_version_is_distinct() -> None:
    with pytest.raises(UnsupportedVersionError):
        content(content_version=2)
    payload = content_to_dict(content())
    payload["content_version"] = 2
    with pytest.raises(UnsupportedVersionError):
        parse_content(json_strict.serialize_strict(payload))


def test_content_identity_and_counter_bounds_are_enforced() -> None:
    for bad_vault_id in ("", "00", "AA" * 16, "zz" * 16, "0" * 33):
        with pytest.raises(VaultContentError):
            content(vault_id=bad_vault_id)
    for value in (0, MAX_GENERATION + 1, True):
        with pytest.raises(VaultContentError):
            content(generation=value)
    for value in (-1, MAX_BACKUP_COUNTER + 1, False):
        with pytest.raises(VaultContentError):
            content(backup_counter=value)
    assert content(generation=MAX_GENERATION, backup_counter=MAX_BACKUP_COUNTER)


def test_timestamps_must_be_canonical_and_monotonic() -> None:
    for bad in (
        "2026-12-01 09:00:00",
        "2026-12-01T09:00:00+00:00",
        "2026-02-30T09:00:00Z",
        "2026-12-01T09:00:00",
        "",
    ):
        with pytest.raises(VaultContentError):
            content(created_at=bad)
    with pytest.raises(VaultContentError):
        content(created_at=UPDATED, updated_at=CREATED)


def test_ordinary_write_increments_generation_by_one_and_refuses_backward_clock() -> None:
    current = content(generation=7)
    next_value = increment_content_for_write(current, updated_at=UPDATED)
    assert next_value.generation == 8
    assert next_value.updated_at == UPDATED
    with pytest.raises(VaultContentError):
        increment_content_for_write(current, updated_at=CREATED)
    with pytest.raises(VaultContentError):
        increment_content_for_write(content(generation=MAX_GENERATION), updated_at=UPDATED)
    with pytest.raises(TypeError):
        increment_content_for_write(object(), updated_at=UPDATED)  # type: ignore[arg-type]


def test_profile_identity_and_algorithm_constraints() -> None:
    for bad_id in (
        "6F1C2A9E-3B4D-4C8A-9E2F-1A2B3C4D5E6F",
        "6f1c2a9e-3b4d-1c8a-9e2f-1a2b3c4d5e6f",
        "not-a-uuid",
    ):
        with pytest.raises(VaultContentError):
            profile(profile_id=bad_id)
    with pytest.raises(UnsupportedVersionError):
        profile(algorithm_version=2)
    with pytest.raises(VaultContentError):
        profile(profile_version=0)
    with pytest.raises(IdentifierError):
        profile(service="")
    with pytest.raises(IdentifierError):
        profile(account="  ")
    with pytest.raises(IdentifierError):
        profile(service="bad\x00service")
    with pytest.raises(IdentifierError):
        profile(service="x" * 257)
    with pytest.raises(IdentifierError):
        profile(account="x" * 321)


def test_profile_history_order_and_limits() -> None:
    base = HistorySnapshot(
        profile_version=1,
        service="Example Mail",
        account="alice@example.invalid",
        policy=policy_record(),
        algorithm_version=1,
        updated_at=CREATED,
    )
    second = HistorySnapshot(
        profile_version=2,
        service="Example Mail",
        account="alice@example.invalid",
        policy=policy_record(),
        algorithm_version=1,
        updated_at=UPDATED,
    )
    assert profile(profile_version=3, history=(base, second))
    with pytest.raises(VaultContentError):
        profile(profile_version=3, history=(second, base))
    with pytest.raises(VaultContentError):
        profile(profile_version=3, history=(base, base))
    with pytest.raises(VaultContentError):
        profile(profile_version=2, history=(second,))
    with pytest.raises(VaultContentError):
        profile(history=(second,))
    with patch("masterkey.vault.content.MAX_PROFILE_HISTORY", 1):
        with pytest.raises(VaultContentError):
            profile(profile_version=3, history=(base, second))
    assert MAX_PROFILE_HISTORY == 50


def test_profile_limit_and_unique_profiles() -> None:
    first = profile()
    with pytest.raises(VaultContentError):
        content(profiles=(first, first))
    with patch("masterkey.vault.content.MAX_PROFILES", 1):
        with pytest.raises(VaultContentError):
            content(profiles=(first, profile()))
    assert MAX_PROFILES == 10_000


def test_policy_record_validation_and_canonical_exclusions() -> None:
    canonical = PolicyRecord.from_policy(PasswordPolicy(excluded=("@", "#", "@")))
    assert canonical.excluded == ("#", "@")
    assert canonical.to_policy().symbol_set_id == 1
    assert set(canonical.categories) == set(CATEGORY_ORDER)
    with pytest.raises(PolicyError):
        PolicyRecord(
            length=7,
            categories={"upper": True, "lower": True, "digits": True, "symbols": True},
            minimums={"upper": 1, "lower": 1, "digits": 1, "symbols": 1},
            excluded=(),
        )
    with pytest.raises(PolicyError):
        PolicyRecord(
            length=16,
            categories={"upper": True},
            minimums={"upper": 1, "lower": 0, "digits": 0, "symbols": 0},
            excluded=(),
        )
    with pytest.raises(PolicyError):
        PolicyRecord.from_policy(PasswordPolicy(excluded=("\x00",)))
    with pytest.raises(PolicyError):
        PolicyRecord.from_policy(PasswordPolicy(excluded=("\ud800",)))
    with pytest.raises(PolicyError):
        PolicyRecord.from_policy(PasswordPolicy(symbols=False))


def test_preferences_defaults_and_ranges() -> None:
    assert Preferences() == Preferences(30, 300, 15)
    assert Preferences(0, 0, 0)
    assert Preferences(3600, 86400, 3600)
    for values in ((-1, 0, 0), (3601, 0, 0), (0, -1, 0), (0, 86401, 0), (0, 0, 3601)):
        with pytest.raises(VaultContentError):
            Preferences(*values)


def test_missing_preference_fields_receive_defaults_but_invalid_values_do_not() -> None:
    payload = content_to_dict(content())
    del payload["preferences"]["clipboard_clear_seconds"]
    del payload["preferences"]["lock_timeout_seconds"]
    parsed = parse_content(json_strict.serialize_strict(payload))
    assert parsed.preferences == Preferences(30, 300, 15)

    payload["preferences"]["unknown"] = 1
    with pytest.raises(VaultContentError):
        parse_content(json_strict.serialize_strict(payload))
    payload = content_to_dict(content())
    payload["preferences"]["clipboard_clear_seconds"] = True
    with pytest.raises(VaultContentError):
        parse_content(json_strict.serialize_strict(payload))


def test_parse_content_rejects_unknown_fields_duplicates_and_wrong_types() -> None:
    payload = content_to_dict(content())
    payload["unknown"] = 1
    with pytest.raises(VaultContentError):
        parse_content(json_strict.serialize_strict(payload))
    with pytest.raises(VaultContentError):
        parse_content(b'{"content_version":1,"content_version":1}')
    with pytest.raises(VaultContentError):
        parse_content(b"[]")
    payload = content_to_dict(content())
    payload["profiles"] = [{"profile_id": "bad"}]
    with pytest.raises(VaultContentError):
        parse_content(json_strict.serialize_strict(payload))


def test_parse_content_checks_envelope_consistency() -> None:
    with pytest.raises(VaultContentError):
        parse_content(serialize_content(content()), expected_vault_id="ff" * 16)
    with pytest.raises(VaultContentError):
        parse_content(serialize_content(content()), expected_generation=2)


def test_serialized_content_size_limit_is_enforced() -> None:
    with patch("masterkey.vault.content.VAULT_MAX_CONTENT_BYTES", 8):
        with pytest.raises(VaultContentError):
            serialize_content(content())
    with pytest.raises(TypeError):
        serialize_content(object())  # type: ignore[arg-type]


def test_format_timestamp_is_utc_seconds() -> None:
    from datetime import datetime, timezone

    assert format_timestamp(datetime(2026, 12, 3, 4, 5, 6, tzinfo=timezone.utc)) == (
        "2026-12-03T04:05:06Z"
    )
    assert format_timestamp(datetime(2026, 12, 3, 4, 5, 6)) == "2026-12-03T04:05:06Z"
