"""Vault content schema (``vault-content-v1``) and strict validation.

Content exists only in memory while the vault is unlocked. Constructors validate every
field and never clamp, repair, or substitute defaults for present invalid values.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from masterkey.constants import (
    ACCOUNT_MAX_CODEPOINTS,
    ALGORITHM_VERSION_V1,
    BACKUP_COUNTER_MIN,
    CATEGORY_ORDER,
    DEFAULT_CLIPBOARD_CLEAR_SECONDS,
    DEFAULT_LOCK_TIMEOUT_SECONDS,
    DEFAULT_REVEAL_TIMEOUT_SECONDS,
    GENERATION_MIN,
    MAX_BACKUP_COUNTER,
    MAX_CLIPBOARD_CLEAR_SECONDS,
    MAX_GENERATION,
    MAX_LOCK_TIMEOUT_SECONDS,
    MAX_PROFILE_HISTORY,
    MAX_PROFILES,
    MAX_REVEAL_TIMEOUT_SECONDS,
    POLICY_MAX_EXCLUSIONS,
    SERVICE_MAX_CODEPOINTS,
    SYMBOL_SET_ID_V1,
    TIMESTAMP_FORMAT,
    TIMESTAMP_PATTERN,
    VAULT_CONTENT_VERSION,
    VAULT_MAX_CONTENT_BYTES,
)
from masterkey.errors import (
    CODE_UNSUPPORTED_CONTENT_VERSION,
    IdentifierError,
    PolicyError,
    UnsupportedVersionError,
    VaultContentError,
)
from masterkey.identity.canonicalize import contains_control_character, trim_white_space
from masterkey.policy.model import PasswordPolicy
from masterkey.policy.validation import validate_policy
from masterkey.versioning import ensure_algorithm_version
from masterkey.vault import json_strict

_TIMESTAMP_RE = re.compile(TIMESTAMP_PATTERN)
_UUID_V4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)


def _is_int(value: object) -> bool:
    """Return ``True`` for real integers, excluding booleans."""
    return isinstance(value, int) and not isinstance(value, bool)


def _require_int(value: object, *, minimum: int, maximum: int, name: str) -> int:
    """Validate an integer range and raise :class:`VaultContentError`."""
    if not _is_int(value) or not (minimum <= value <= maximum):
        raise VaultContentError()
    return int(value)


def _validate_timestamp(value: object, *, name: str) -> str:
    """Validate an RFC 3339 UTC timestamp with seconds precision."""
    if not isinstance(value, str) or _TIMESTAMP_RE.fullmatch(value) is None:
        raise VaultContentError()
    try:
        datetime.strptime(value, TIMESTAMP_FORMAT)
    except ValueError as exc:
        raise VaultContentError() from exc
    return value


def _timestamp_value(value: str) -> datetime:
    """Return a parsed timestamp in UTC."""
    return datetime.strptime(value, TIMESTAMP_FORMAT).replace(tzinfo=timezone.utc)


def format_timestamp(now: datetime | None = None) -> str:
    """Return ``now`` as the canonical RFC 3339 UTC seconds timestamp."""
    moment = now if now is not None else datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime(TIMESTAMP_FORMAT)


def _validate_identifier(value: object, max_codepoints: int) -> str:
    """Validate display text without silently trimming forbidden controls."""
    if not isinstance(value, str):
        raise IdentifierError("ID_EMPTY")
    if contains_control_character(value):
        raise IdentifierError("ID_CONTROL")
    trimmed = trim_white_space(value)
    if not trimmed:
        raise IdentifierError("ID_EMPTY")
    if len(value) > max_codepoints:
        raise IdentifierError("ID_TOO_LONG")
    return value


def _validate_profile_id(value: object) -> str:
    """Require a lowercase canonical UUIDv4."""
    if not isinstance(value, str) or _UUID_V4_RE.fullmatch(value) is None:
        raise VaultContentError()
    try:
        parsed = uuid.UUID(value)
    except ValueError as exc:
        raise VaultContentError() from exc
    if str(parsed) != value or parsed.version != 4:
        raise VaultContentError()
    return value


def _validate_codepoint(char: object) -> str:
    """Require one non-control, non-surrogate Unicode scalar value."""
    if not isinstance(char, str) or len(char) != 1:
        raise PolicyError("POLICY_INVALID_CODEPOINT")
    codepoint = ord(char)
    if 0xD800 <= codepoint <= 0xDFFF:
        raise PolicyError("POLICY_INVALID_CODEPOINT")
    if codepoint <= 0x1F or codepoint == 0x7F or 0x80 <= codepoint <= 0x9F:
        raise PolicyError("POLICY_INVALID_CODEPOINT")
    return char


@dataclass(frozen=True)
class Preferences:
    """Non-derivation user settings stored in vault content."""

    clipboard_clear_seconds: int = DEFAULT_CLIPBOARD_CLEAR_SECONDS
    lock_timeout_seconds: int = DEFAULT_LOCK_TIMEOUT_SECONDS
    reveal_timeout_seconds: int = DEFAULT_REVEAL_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        """Validate every preference range."""
        _require_int(
            self.clipboard_clear_seconds,
            minimum=0,
            maximum=MAX_CLIPBOARD_CLEAR_SECONDS,
            name="clipboard_clear_seconds",
        )
        _require_int(
            self.lock_timeout_seconds,
            minimum=0,
            maximum=MAX_LOCK_TIMEOUT_SECONDS,
            name="lock_timeout_seconds",
        )
        _require_int(
            self.reveal_timeout_seconds,
            minimum=0,
            maximum=MAX_REVEAL_TIMEOUT_SECONDS,
            name="reveal_timeout_seconds",
        )


@dataclass(frozen=True)
class PolicyRecord:
    """Persisted projection of Feature 001 :class:`PasswordPolicy`."""

    length: int
    categories: Mapping[str, bool]
    minimums: Mapping[str, int]
    excluded: tuple[str, ...]

    def __post_init__(self) -> None:
        """Validate and canonicalize the record."""
        if not isinstance(self.categories, Mapping) or not isinstance(self.minimums, Mapping):
            raise PolicyError("POLICY_TYPE")
        if set(self.categories) != set(CATEGORY_ORDER):
            raise PolicyError("POLICY_TYPE")
        if set(self.minimums) != set(CATEGORY_ORDER):
            raise PolicyError("POLICY_TYPE")
        flags: dict[str, bool] = {}
        for name in CATEGORY_ORDER:
            value = self.categories[name]
            if not isinstance(value, bool):
                raise PolicyError("POLICY_TYPE")
            flags[name] = value
        minimums: dict[str, int] = {}
        for name in CATEGORY_ORDER:
            value = self.minimums[name]
            if not _is_int(value) or value < 0:
                raise PolicyError("POLICY_MIN_NEGATIVE")
            if value > 128:
                raise PolicyError("POLICY_MIN_RANGE")
            minimums[name] = int(value)
        if not isinstance(self.excluded, (tuple, list)):
            raise PolicyError("POLICY_INVALID_CODEPOINT")
        excluded: list[str] = []
        for char in self.excluded:
            _validate_codepoint(char)
            excluded.append(char)
        canonical_excluded = tuple(sorted(set(excluded), key=ord))
        if len(canonical_excluded) > POLICY_MAX_EXCLUSIONS:
            raise PolicyError("POLICY_TOO_MANY_EXCLUSIONS")
        object.__setattr__(self, "categories", dict(flags))
        object.__setattr__(self, "minimums", dict(minimums))
        object.__setattr__(self, "excluded", canonical_excluded)
        validate_policy(self.to_policy())

    def to_policy(self) -> PasswordPolicy:
        """Return the equivalent Feature 001 policy with implied ``symbol_set_id = 1``."""
        return PasswordPolicy(
            length=self.length,
            upper=bool(self.categories["upper"]),
            lower=bool(self.categories["lower"]),
            digits=bool(self.categories["digits"]),
            symbols=bool(self.categories["symbols"]),
            min_upper=int(self.minimums["upper"]),
            min_lower=int(self.minimums["lower"]),
            min_digits=int(self.minimums["digits"]),
            min_symbols=int(self.minimums["symbols"]),
            excluded=tuple(self.excluded),
            symbol_set_id=SYMBOL_SET_ID_V1,
        )

    @classmethod
    def from_policy(cls, policy: PasswordPolicy) -> "PolicyRecord":
        """Project a validated Feature 001 policy into a vault record."""
        validate_policy(policy)
        return cls(
            length=policy.length,
            categories=dict(policy.categories),
            minimums=dict(policy.minimums),
            excluded=tuple(policy.excluded),
        )


@dataclass(frozen=True)
class HistorySnapshot:
    """One prior derivation-relevant state of a stored profile."""

    profile_version: int
    service: str
    account: str
    policy: PolicyRecord
    algorithm_version: int
    updated_at: str

    def __post_init__(self) -> None:
        """Validate a snapshot."""
        _require_int(
            self.profile_version,
            minimum=1,
            maximum=MAX_GENERATION,
            name="profile_version",
        )
        _validate_identifier(self.service, SERVICE_MAX_CODEPOINTS)
        _validate_identifier(self.account, ACCOUNT_MAX_CODEPOINTS)
        if not isinstance(self.policy, PolicyRecord):
            raise VaultContentError()
        ensure_algorithm_version(self.algorithm_version)
        _validate_timestamp(self.updated_at, name="updated_at")


@dataclass(frozen=True)
class StoredProfile:
    """A persisted service profile with identity, timestamps, and bounded history."""

    profile_id: str
    service: str
    account: str
    policy: PolicyRecord
    algorithm_version: int
    profile_version: int
    created_at: str
    updated_at: str
    history: tuple[HistorySnapshot, ...]

    def __post_init__(self) -> None:
        """Validate every constrained profile field."""
        _validate_profile_id(self.profile_id)
        _validate_identifier(self.service, SERVICE_MAX_CODEPOINTS)
        _validate_identifier(self.account, ACCOUNT_MAX_CODEPOINTS)
        if not isinstance(self.policy, PolicyRecord):
            raise VaultContentError()
        ensure_algorithm_version(self.algorithm_version)
        _require_int(
            self.profile_version,
            minimum=1,
            maximum=MAX_GENERATION,
            name="profile_version",
        )
        _validate_timestamp(self.created_at, name="created_at")
        _validate_timestamp(self.updated_at, name="updated_at")
        if _timestamp_value(self.updated_at) < _timestamp_value(self.created_at):
            raise VaultContentError()
        if not isinstance(self.history, (tuple, list)):
            raise VaultContentError()
        if len(self.history) > MAX_PROFILE_HISTORY:
            raise VaultContentError()
        previous = 0
        for snapshot in self.history:
            if not isinstance(snapshot, HistorySnapshot):
                raise VaultContentError()
            if snapshot.profile_version <= previous:
                raise VaultContentError()
            if snapshot.profile_version >= self.profile_version:
                raise VaultContentError()
            if _timestamp_value(snapshot.updated_at) > _timestamp_value(self.updated_at):
                raise VaultContentError()
            previous = snapshot.profile_version
        object.__setattr__(self, "history", tuple(self.history))


@dataclass(frozen=True)
class VaultContent:
    """The decrypted ``vault-content-v1`` object."""

    content_version: int
    vault_id: str
    generation: int
    backup_counter: int
    created_at: str
    updated_at: str
    profiles: tuple[StoredProfile, ...]
    preferences: Preferences

    def __post_init__(self) -> None:
        """Validate the complete content object."""
        if (
            not _is_int(self.content_version)
            or self.content_version != VAULT_CONTENT_VERSION
        ):
            raise UnsupportedVersionError(code=CODE_UNSUPPORTED_CONTENT_VERSION)
        if (
            not isinstance(self.vault_id, str)
            or len(self.vault_id) != 32
            or any(char not in "0123456789abcdef" for char in self.vault_id)
        ):
            raise VaultContentError()
        _require_int(
            self.generation,
            minimum=GENERATION_MIN,
            maximum=MAX_GENERATION,
            name="generation",
        )
        _require_int(
            self.backup_counter,
            minimum=BACKUP_COUNTER_MIN,
            maximum=MAX_BACKUP_COUNTER,
            name="backup_counter",
        )
        _validate_timestamp(self.created_at, name="created_at")
        _validate_timestamp(self.updated_at, name="updated_at")
        if _timestamp_value(self.updated_at) < _timestamp_value(self.created_at):
            raise VaultContentError()
        if not isinstance(self.profiles, (tuple, list)):
            raise VaultContentError()
        if len(self.profiles) > MAX_PROFILES:
            raise VaultContentError()
        identifiers: set[str] = set()
        for profile in self.profiles:
            if not isinstance(profile, StoredProfile):
                raise VaultContentError()
            if profile.profile_id in identifiers:
                raise VaultContentError()
            identifiers.add(profile.profile_id)
        if not isinstance(self.preferences, Preferences):
            raise VaultContentError()
        object.__setattr__(self, "profiles", tuple(self.profiles))


def validate_content_transition(previous: VaultContent, current: VaultContent) -> None:
    """Require ordinary writes to increment by one and never move time backward."""
    if not isinstance(previous, VaultContent) or not isinstance(current, VaultContent):
        raise TypeError("content values must be VaultContent")
    if current.vault_id != previous.vault_id:
        raise VaultContentError()
    if current.generation != previous.generation + 1:
        raise VaultContentError()
    if _timestamp_value(current.updated_at) < _timestamp_value(previous.updated_at):
        raise VaultContentError()


def _policy_to_dict(policy: PolicyRecord) -> dict[str, Any]:
    """Return the canonical JSON object for a policy record."""
    return {
        "length": policy.length,
        "categories": {name: bool(policy.categories[name]) for name in CATEGORY_ORDER},
        "minimums": {name: int(policy.minimums[name]) for name in CATEGORY_ORDER},
        "excluded": list(policy.excluded),
    }


def content_to_dict(content: VaultContent) -> dict[str, Any]:
    """Return the serializable strict-JSON object for vault content."""
    profiles: list[dict[str, Any]] = []
    for profile in content.profiles:
        history = [
            {
                "profile_version": snapshot.profile_version,
                "service": snapshot.service,
                "account": snapshot.account,
                "policy": _policy_to_dict(snapshot.policy),
                "algorithm_version": snapshot.algorithm_version,
                "updated_at": snapshot.updated_at,
            }
            for snapshot in profile.history
        ]
        profiles.append(
            {
                "profile_id": profile.profile_id,
                "service": profile.service,
                "account": profile.account,
                "policy": _policy_to_dict(profile.policy),
                "algorithm_version": profile.algorithm_version,
                "profile_version": profile.profile_version,
                "created_at": profile.created_at,
                "updated_at": profile.updated_at,
                "history": history,
            }
        )
    return {
        "content_version": content.content_version,
        "vault_id": content.vault_id,
        "generation": content.generation,
        "backup_counter": content.backup_counter,
        "created_at": content.created_at,
        "updated_at": content.updated_at,
        "profiles": profiles,
        "preferences": {
            "clipboard_clear_seconds": content.preferences.clipboard_clear_seconds,
            "lock_timeout_seconds": content.preferences.lock_timeout_seconds,
            "reveal_timeout_seconds": content.preferences.reveal_timeout_seconds,
        },
    }


def serialize_content(content: VaultContent) -> bytes:
    """Serialize and size-check vault content as strict UTF-8 JSON."""
    if not isinstance(content, VaultContent):
        raise TypeError("content must be VaultContent")
    encoded = json_strict.serialize_strict(content_to_dict(content))
    if len(encoded) > VAULT_MAX_CONTENT_BYTES:
        raise VaultContentError()
    return encoded


def _policy_from_object(value: Any) -> PolicyRecord:
    """Parse a policy object with an exact field allowlist."""
    obj = json_strict.require_object(value, where="policy")
    json_strict.require_exact_keys(
        obj,
        ("length", "categories", "minimums", "excluded"),
        where="policy",
    )
    length = json_strict.require_int(obj["length"], where="policy.length")
    categories_raw = json_strict.require_object(obj["categories"], where="policy.categories")
    minimums_raw = json_strict.require_object(obj["minimums"], where="policy.minimums")
    json_strict.require_exact_keys(categories_raw, CATEGORY_ORDER, where="policy.categories")
    json_strict.require_exact_keys(minimums_raw, CATEGORY_ORDER, where="policy.minimums")
    categories: dict[str, bool] = {}
    minimums: dict[str, int] = {}
    for name in CATEGORY_ORDER:
        categories[name] = json_strict.require_bool(
            categories_raw[name], where=f"policy.categories.{name}"
        )
        minimums[name] = json_strict.require_int(
            minimums_raw[name], where=f"policy.minimums.{name}"
        )
    excluded_raw = json_strict.require_list(obj["excluded"], where="policy.excluded")
    excluded: list[str] = []
    for index, char in enumerate(excluded_raw):
        text = json_strict.require_str(char, where=f"policy.excluded[{index}]")
        if len(text) != 1:
            raise json_strict.StrictJSONError("excluded entries must be single code points")
        excluded.append(text)
    return PolicyRecord(
        length=length,
        categories=categories,
        minimums=minimums,
        excluded=tuple(excluded),
    )


def _history_from_object(value: Any) -> HistorySnapshot:
    """Parse one history snapshot."""
    obj = json_strict.require_object(value, where="history snapshot")
    json_strict.require_exact_keys(
        obj,
        ("profile_version", "service", "account", "policy", "algorithm_version", "updated_at"),
        where="history snapshot",
    )
    return HistorySnapshot(
        profile_version=json_strict.require_int(
            obj["profile_version"], where="history.profile_version"
        ),
        service=json_strict.require_str(obj["service"], where="history.service"),
        account=json_strict.require_str(obj["account"], where="history.account"),
        policy=_policy_from_object(obj["policy"]),
        algorithm_version=json_strict.require_int(
            obj["algorithm_version"], where="history.algorithm_version"
        ),
        updated_at=json_strict.require_str(obj["updated_at"], where="history.updated_at"),
    )


def _profile_from_object(value: Any) -> StoredProfile:
    """Parse one stored profile."""
    obj = json_strict.require_object(value, where="profile")
    json_strict.require_exact_keys(
        obj,
        (
            "profile_id",
            "service",
            "account",
            "policy",
            "algorithm_version",
            "profile_version",
            "created_at",
            "updated_at",
            "history",
        ),
        where="profile",
    )
    history_raw = json_strict.require_list(obj["history"], where="profile.history")
    history = tuple(_history_from_object(item) for item in history_raw)
    return StoredProfile(
        profile_id=json_strict.require_str(obj["profile_id"], where="profile.profile_id"),
        service=json_strict.require_str(obj["service"], where="profile.service"),
        account=json_strict.require_str(obj["account"], where="profile.account"),
        policy=_policy_from_object(obj["policy"]),
        algorithm_version=json_strict.require_int(
            obj["algorithm_version"], where="profile.algorithm_version"
        ),
        profile_version=json_strict.require_int(
            obj["profile_version"], where="profile.profile_version"
        ),
        created_at=json_strict.require_str(obj["created_at"], where="profile.created_at"),
        updated_at=json_strict.require_str(obj["updated_at"], where="profile.updated_at"),
        history=history,
    )


def parse_content(
    data: bytes | str,
    *,
    expected_vault_id: str | None = None,
    expected_generation: int | None = None,
) -> VaultContent:
    """Parse and fully validate decrypted vault content.

    Any structural, schema, or consistency failure is reported as
    :class:`VaultContentError`, except an unknown content version which raises
    :class:`UnsupportedVersionError`.
    """
    try:
        raw = json_strict.parse_strict(data, max_bytes=VAULT_MAX_CONTENT_BYTES)
        obj = json_strict.require_object(raw, where="vault content")
        json_strict.require_exact_keys(
            obj,
            (
                "content_version",
                "vault_id",
                "generation",
                "backup_counter",
                "created_at",
                "updated_at",
                "profiles",
                "preferences",
            ),
            where="vault content",
        )
        version = json_strict.require_int(obj["content_version"], where="content_version")
        if version != VAULT_CONTENT_VERSION:
            raise UnsupportedVersionError(code=CODE_UNSUPPORTED_CONTENT_VERSION)
        vault_id = json_strict.require_str(obj["vault_id"], where="vault_id")
        generation = json_strict.require_int(obj["generation"], where="generation")
        backup_counter = json_strict.require_int(
            obj["backup_counter"], where="backup_counter"
        )
        profiles_raw = json_strict.require_list(obj["profiles"], where="profiles")
        profiles = tuple(_profile_from_object(item) for item in profiles_raw)
        preferences_obj = json_strict.require_object(
            obj["preferences"], where="preferences"
        )
        allowed_preferences = {
            "clipboard_clear_seconds",
            "lock_timeout_seconds",
            "reveal_timeout_seconds",
        }
        if not set(preferences_obj).issubset(allowed_preferences):
            raise json_strict.StrictJSONError(
                "preferences contain unknown fields"
            )
        defaults = Preferences()
        preferences = Preferences(
            clipboard_clear_seconds=(
                json_strict.require_int(
                    preferences_obj["clipboard_clear_seconds"],
                    where="preferences.clipboard_clear_seconds",
                )
                if "clipboard_clear_seconds" in preferences_obj
                else defaults.clipboard_clear_seconds
            ),
            lock_timeout_seconds=(
                json_strict.require_int(
                    preferences_obj["lock_timeout_seconds"],
                    where="preferences.lock_timeout_seconds",
                )
                if "lock_timeout_seconds" in preferences_obj
                else defaults.lock_timeout_seconds
            ),
            reveal_timeout_seconds=(
                json_strict.require_int(
                    preferences_obj["reveal_timeout_seconds"],
                    where="preferences.reveal_timeout_seconds",
                )
                if "reveal_timeout_seconds" in preferences_obj
                else defaults.reveal_timeout_seconds
            ),
        )
        content = VaultContent(
            content_version=version,
            vault_id=vault_id,
            generation=generation,
            backup_counter=backup_counter,
            created_at=json_strict.require_str(obj["created_at"], where="created_at"),
            updated_at=json_strict.require_str(obj["updated_at"], where="updated_at"),
            profiles=profiles,
            preferences=preferences,
        )
        if expected_vault_id is not None and content.vault_id != expected_vault_id:
            raise VaultContentError()
        if expected_generation is not None and content.generation != expected_generation:
            raise VaultContentError()
        if len(serialize_content(content)) > VAULT_MAX_CONTENT_BYTES:
            raise VaultContentError()
        return content
    except UnsupportedVersionError:
        raise
    except json_strict.StrictJSONError as exc:
        raise VaultContentError() from exc
    except (IdentifierError, PolicyError, ValueError, TypeError) as exc:
        raise VaultContentError() from exc


def increment_content_for_write(
    content: VaultContent,
    *,
    updated_at: str,
    profiles: tuple[StoredProfile, ...] | None = None,
    preferences: Preferences | None = None,
    backup_counter: int | None = None,
) -> VaultContent:
    """Return the next ordinary content state, incrementing generation by one."""
    if not isinstance(content, VaultContent):
        raise TypeError("content must be VaultContent")
    if content.generation >= MAX_GENERATION:
        raise VaultContentError()
    selected_profiles = content.profiles if profiles is None else tuple(profiles)
    selected_preferences = content.preferences if preferences is None else preferences
    selected_counter = content.backup_counter if backup_counter is None else backup_counter
    next_content = VaultContent(
        content_version=content.content_version,
        vault_id=content.vault_id,
        generation=content.generation + 1,
        backup_counter=selected_counter,
        created_at=content.created_at,
        updated_at=updated_at,
        profiles=selected_profiles,
        preferences=selected_preferences,
    )
    validate_content_transition(content, next_content)
    return next_content
