"""Extra validation-branch coverage for vault content records and parsing.

These tests exercise defensive rejection paths only. They do not change any validation
rule, serialization format, or cryptographic behavior.
"""

from __future__ import annotations

import uuid

import pytest

from masterkey.errors import IdentifierError, PolicyError, VaultContentError
from masterkey.policy.model import PasswordPolicy
from masterkey.vault import content as content_module
from masterkey.vault import json_strict
from masterkey.vault.content import (
    HistorySnapshot,
    PolicyRecord,
    Preferences,
    StoredProfile,
    VaultContent,
    content_to_dict,
    parse_content,
    validate_content_transition,
)

CREATED = "2026-12-01T09:00:00Z"
UPDATED = "2026-12-02T10:00:00Z"
VAULT_ID = "00112233445566778899aabbccddeeff"


def _policy() -> PolicyRecord:
    return PolicyRecord.from_policy(PasswordPolicy())


def _preferences() -> Preferences:
    return Preferences()


def _content(**overrides: object) -> VaultContent:
    values: dict[str, object] = {
        "content_version": 1,
        "vault_id": VAULT_ID,
        "generation": 1,
        "backup_counter": 0,
        "created_at": CREATED,
        "updated_at": UPDATED,
        "profiles": (),
        "preferences": _preferences(),
    }
    values.update(overrides)
    return VaultContent(**values)  # type: ignore[arg-type]


def _snapshot(
    *,
    profile_version: int = 1,
    updated_at: str = CREATED,
    policy: object | None = None,
) -> HistorySnapshot:
    return HistorySnapshot(
        profile_version=profile_version,
        service="Example Mail",
        account="alice@example.invalid",
        policy=_policy() if policy is None else policy,  # type: ignore[arg-type]
        algorithm_version=1,
        updated_at=updated_at,
    )


def _profile(
    *,
    profile_id: str | None = None,
    policy: object | None = None,
    created_at: str = CREATED,
    updated_at: str = UPDATED,
    history: object = (),
    profile_version: int = 1,
) -> StoredProfile:
    return StoredProfile(
        profile_id=profile_id or str(uuid.uuid4()),
        service="Example Mail",
        account="alice@example.invalid",
        policy=_policy() if policy is None else policy,  # type: ignore[arg-type]
        algorithm_version=1,
        profile_version=profile_version,
        created_at=created_at,
        updated_at=updated_at,
        history=history,  # type: ignore[arg-type]
    )


def test_identifier_and_profile_id_defensive_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(IdentifierError):
        _profile(profile_id=str(uuid.uuid4())).__class__(
            profile_id=str(uuid.uuid4()),
            service=123,  # type: ignore[arg-type]
            account="a",
            policy=_policy(),
            algorithm_version=1,
            profile_version=1,
            created_at=CREATED,
            updated_at=UPDATED,
            history=(),
        )

    # Regex-valid value whose UUID constructor still rejects it.
    monkeypatch.setattr(
        content_module.uuid,
        "UUID",
        lambda _value: (_ for _ in ()).throw(ValueError("bad")),
    )
    with pytest.raises(VaultContentError):
        _profile(profile_id="12345678-1234-4321-8321-123456789abc")

    # Regex-valid value whose parsed form is not a canonical v4 UUID.
    monkeypatch.setattr(
        content_module.uuid,
        "UUID",
        lambda _value: type(
            "Parsed",
            (),
            {"version": 1, "__str__": lambda self: "not-the-same"},
        )(),
    )
    with pytest.raises(VaultContentError):
        _profile(profile_id="12345678-1234-4321-8321-123456789abc")


def test_policy_record_rejects_malformed_fields() -> None:
    valid_categories = {"upper": True, "lower": True, "digits": True, "symbols": True}
    valid_minimums = {"upper": 1, "lower": 1, "digits": 1, "symbols": 1}
    with pytest.raises(PolicyError):
        PolicyRecord(length=16, categories=[], minimums=valid_minimums, excluded=())  # type: ignore[arg-type]
    with pytest.raises(PolicyError):
        PolicyRecord(length=16, categories=valid_categories, minimums={"upper": 1}, excluded=())
    with pytest.raises(PolicyError):
        PolicyRecord(
            length=16,
            categories={**valid_categories, "upper": 1},  # type: ignore[dict-item]
            minimums=valid_minimums,
            excluded=(),
        )
    with pytest.raises(PolicyError):
        PolicyRecord(
            length=16,
            categories=valid_categories,
            minimums={**valid_minimums, "upper": -1},
            excluded=(),
        )
    with pytest.raises(PolicyError):
        PolicyRecord(
            length=16,
            categories=valid_categories,
            minimums={**valid_minimums, "upper": 129},
            excluded=(),
        )
    with pytest.raises(PolicyError):
        PolicyRecord(length=16, categories=valid_categories, minimums=valid_minimums, excluded="ab")  # type: ignore[arg-type]
    with pytest.raises(PolicyError):
        PolicyRecord(
            length=16, categories=valid_categories, minimums=valid_minimums, excluded=("ab",)
        )
    with pytest.raises(PolicyError):
        PolicyRecord(
            length=16, categories=valid_categories, minimums=valid_minimums, excluded=("\ud800",)
        )
    with pytest.raises(PolicyError):
        PolicyRecord(
            length=16, categories=valid_categories, minimums=valid_minimums, excluded=("\x00",)
        )
    monkeypatch = pytest.MonkeyPatch()
    try:
        monkeypatch.setattr(content_module, "POLICY_MAX_EXCLUSIONS", 1)
        with pytest.raises(PolicyError):
            PolicyRecord(
                length=16,
                categories=valid_categories,
                minimums=valid_minimums,
                excluded=("#", "@"),
            )
    finally:
        monkeypatch.undo()


def test_history_snapshot_and_stored_profile_defensive_branches() -> None:
    with pytest.raises(VaultContentError):
        _snapshot(policy=object())

    with pytest.raises(VaultContentError):
        _profile(policy=object())
    with pytest.raises(VaultContentError):
        _profile(created_at=UPDATED, updated_at=CREATED)
    with pytest.raises(VaultContentError):
        _profile(history="bad")
    with pytest.raises(VaultContentError):
        _profile(history=(object(),))
    with pytest.raises(VaultContentError):
        _profile(
            updated_at=CREATED,
            profile_version=2,
            history=(_snapshot(profile_version=1, updated_at=UPDATED),),
        )


def test_vault_content_defensive_branches() -> None:
    with pytest.raises(VaultContentError):
        _content(profiles="bad")
    with pytest.raises(VaultContentError):
        _content(profiles=(object(),))
    with pytest.raises(VaultContentError):
        _content(preferences=object())


def test_validate_content_transition_rejects_bad_inputs() -> None:
    current = _content()
    with pytest.raises(TypeError):
        validate_content_transition(object(), current)  # type: ignore[arg-type]
    with pytest.raises(VaultContentError):
        validate_content_transition(current, _content(vault_id="ff" * 16))
    with pytest.raises(VaultContentError):
        validate_content_transition(current, _content(generation=3))


def test_parse_content_rejects_bad_exclusions_and_catches_identifier_errors() -> None:
    payload = content_to_dict(_content(profiles=(_profile(),)))
    payload["profiles"][0]["policy"]["excluded"] = [1]
    with pytest.raises(VaultContentError):
        parse_content(json_strict.serialize_strict(payload))

    payload = content_to_dict(_content(profiles=(_profile(),)))
    payload["profiles"][0]["policy"]["excluded"] = ["ab"]
    with pytest.raises(VaultContentError):
        parse_content(json_strict.serialize_strict(payload))

    payload = content_to_dict(_content(profiles=(_profile(),)))
    payload["profiles"][0]["service"] = ""
    with pytest.raises(VaultContentError):
        parse_content(json_strict.serialize_strict(payload))


def test_parse_content_size_guard_after_construction(monkeypatch: pytest.MonkeyPatch) -> None:
    class Oversized(bytes):
        def __len__(self) -> int:
            return 10**9

    monkeypatch.setattr(content_module, "serialize_content", lambda _value: Oversized(b"{}"))
    with pytest.raises(VaultContentError):
        parse_content(json_strict.serialize_strict(content_to_dict(_content())))
