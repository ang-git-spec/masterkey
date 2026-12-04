# Data Model: PySide6 Desktop Application

**Model**: `data-model.md` — `vault-content-v1` / `preferences-v1` / `policy-encode-v1` / `idnorm-v1` / `pwdgen-v1`

All entities and constraints are technology-agnostic; no framework-, language-, or tool-specific references. Field ranges and defaults follow the approved vault schema (`docs/vault-and-backup-spec.md`, V-04) and password-generation spec.

---

## Entity: User

**Description**: Operates the desktop application; owns one vault per two-secret context.

**Fields**: None (user is the session owner; identification is the passphrase + keyfile binding).

**Constraints**: None.

---

## Entity: Vault

**Description**: Encrypted local data store; persists vault content as `vault-content-v1`; contains profiles, preferences, generation metadata.

**Fields**:

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `vault_id` | `str` (lowercase hex, 32 chars) | Unique per vault; generated from 16 cryptographically random bytes | Immutable after creation |
| `content_version` | `int` | Fixed to `1` | Content schema version |
| `generation` | `int` | `0 <= generation <= 2^32 - 1`; increments by exactly 1 on each successful content write; restore sets per FR-008 | Monotonic; backward write refused |
| `backup_counter` | `int` | `0 <= backup_counter <= 2^32 - 1`; increments on backup creation | Tracks backups created |
| `created_at` | `str` (RFC 3339 UTC) | Set at vault creation; immutable | Never moves backward |
| `updated_at` | `str` (RFC 3339 UTC) | Updated on each content write; MUST NOT be earlier than the value it replaces; backward-clock write refused | Monotonic |
| `profiles` | `list` of `StoredProfile` | Max 10,000 profiles; operations preserve schema validity | See `StoredProfile` |
| `preferences` | `Preferences` | Never affects password derivation; never increments profile version or creates history | See `Preferences` |

**Constraints**: `updated_at` monotonic; `generation` monotonic; content version fixed to v1.

---

## Entity: StoredProfile

**Description**: Persistent service profile; extends Feature 001 derivation fields with identity, timestamps, and bounded history.

**Fields**:

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `profile_id` | `str` (lowercase UUIDv4) | Unique per profile | Immutable; generated at creation |
| `service` | `str` | Display text 1-256 code points, no C0/C1/NUL; canonicalized at generation time via `idnorm-v1`; stored unchanged | Display text preserved |
| `account` | `str` | Display text 1-320 code points, no C0/C1/NUL; canonicalized at generation time via `idnorm-v1`; stored unchanged | Display text preserved |
| `policy` | `Policy` | Valid policy; see `Policy` | Derivation input |
| `algorithm_version` | `int` | Fixed to `1` | v1 only |
| `profile_version` | `int` | Starts at `1`; increments by exactly `1` on derivation-relevant changes; non-derivation changes do NOT increment | Monotonic |
| `history` | `list` of `HistorySnapshot` | At most 50 snapshots; oldest dropped when full; append-only on derivation-relevant changes | Bounded |
| `created_at` | `str` (RFC 3339 UTC) | Set at profile creation; immutable | — |
| `updated_at` | `str` (RFC 3339 UTC) | Updated on profile modification; MUST NOT be earlier than previous value | Monotonic |

**Constraints**:
- **Derivation-relevant change**: affects canonical service bytes, canonical account bytes, canonical policy bytes, or algorithm version. Increments `profile_version` by exactly 1 and appends a `HistorySnapshot`.
- **Non-derivation change**: preference-only changes (`Preferences.*`) do NOT increment `profile_version` and do NOT append history.

---

## Entity: Policy

**Description**: Password rules for one derivation profile (`policy-encode-v1`).

**Fields**:

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `length` | `int` | `8 <= length <= 128`; default `16` | Total output length |
| `upper` | `bool` | `true`/`false` | Enable uppercase |
| `lower` | `bool` | `true`/`false` | Enable lowercase |
| `digits` | `bool` | `true`/`false` | Enable digits |
| `symbols` | `bool` | `true`/`false` | Enable symbols |
| `minimums` | `object` | Per-category minimums; each >= 0; sum of enabled minimums <= length; categories disabled => minimum 0 | Enforced at validation/generation |
| `excluded` | `list` of `str` (single codepoint chars) | Each exactly one Unicode scalar value; no C0/C1/NUL; max 256 entries; deduped/sorted canonically | Exclusions outside enabled categories have no effect |
| `symbol_set_id` | `int` | Fixed to `1` for v1 | Canonical symbol set |

**Constraints**: At least one category enabled; enabled categories must be satisfiable after exclusions and minimums.

---

## Entity: HistorySnapshot

**Description**: Prior derivation-relevant state of a profile.

**Fields**:

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `profile_version` | `int` | Strictly increasing and < current `StoredProfile.profile_version` | Snapshot version |
| `service` | `str` | Same limits as `StoredProfile.service` | Prior value |
| `account` | `str` | Same limits as `StoredProfile.account` | Prior value |
| `policy` | `Policy` | Valid policy | Prior value |
| `algorithm_version` | `int` | Supported version in effect | Prior value |
| `updated_at` | `str` (RFC 3339 UTC) | Timestamp of that prior state | — |

**Constraints**: Max 50 per profile; oldest-first order.

---

## Entity: Preferences

**Description**: User settings stored in vault content; never affect password derivation (Constitution I applies).

**Fields**:

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `clipboard_clear_seconds` | `int` | `0 <= value <= 3600`; default `30`; `0` disables automatic clearing | Approved vault-schema range |
| `lock_timeout_seconds` | `int` | `0 <= value <= 86400`; default `300`; `0` disables idle locking | Approved vault-schema range |
| `reveal_timeout_seconds` | `int` | `0 <= value <= 3600`; default `15`; `0` requires manual hide | Approved vault-schema range |

**Constraints**: Preference changes are non-derivation; no profile version/history side effects.

---

## Entity: Backup

**Description**: Encrypted vault-content snapshot (`backup-format-v1`).

**Fields**:

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `backup_id` | `str` (lowercase hex, 32 chars) | Generated from 16 cryptographically random bytes | Immutable |
| `created_unix` | `int` | Unix seconds, `>= 0` | Immutable |
| `source_vault_id` | `str` (lowercase hex, 32 chars) | Must equal source vault `vault_id` | Binding |
| `source_generation` | `int` | Generation at backup creation; `>= 1` | Binding |
| `ciphertext` | `bytes` (stored as base64 in envelope) | Exact vault content encrypted under `K_backup` | No plaintext outside decrypt boundary |

**Constraints**: Verify-without-apply leaves live vault/marker unchanged; restore requires confirmation and preserves pre-restore copy.

---

## Entity: Keyfile

**Description**: Dedicated versioned binary keyfile (`MKEYFILE` v1), required by two-secret model.

**Fields**:

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `magic` | `bytes` | Exactly `MKEYFILE` | Format identifier |
| `format_version` | `int` | `1` | Versioned |
| `kdf_id` | `int` | `1` (Argon2id) | Approved KDF |
| `kdf_version` | `int` | `19` | Argon2 version |
| `file_size` | `int` | Exactly `144` bytes | Exact-size validation |
| `salt` | `bytes` | 16 bytes | KDF salt |
| `key_material` | `bytes` | 32 bytes (256-bit independent randomness) | Secret material |
| `integrity_tag` | `bytes` | 32-byte HMAC-SHA-256 tag | Integrity/authenticity check |

**Constraints**: Export copies exact 144 bytes; import verifies structure and integrity tag before use; keyfile is never included in backups.

---

## Entity: GeneratedPassword

**Description**: Transient generated password value; returned only after explicit user request (Constitution I).

**Fields**:

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `value` | `str` | ASCII; exactly `Policy.length` characters; satisfies enabled categories/minimums; contains no excluded chars | Transient; never persisted/logged/cached |

**Constraints**: No persistent storage; cleared from UI/session on lock/exit where present.

---

## Cross-Entity Rules

| Rule | Entity/Field |
|---|---|
| `updated_at` monotonic (vault) | `Vault.updated_at` MUST NOT move backward; backward-clock write refused |
| `updated_at` monotonic (profile) | `StoredProfile.updated_at` MUST NOT move backward |
| `generation` monotonic | `Vault.generation` increments by exactly 1 on successful content write; restore per FR-008 |
| `backup_counter` monotonic | `Vault.backup_counter` increments on backup creation; bounded by `2^32-1` |
| `profile_version` increment | Derivation-relevant changes increment `StoredProfile.profile_version` by exactly 1; preference-only changes do not |
| `history` append/bound | Derivation-relevant changes append `HistorySnapshot`; oldest dropped when > 50 |
| Preferences do not affect derivation | `Preferences.clipboard_clear_seconds`, `Preferences.lock_timeout_seconds`, `Preferences.reveal_timeout_seconds` never affect generation |
| Canonicalization at generation time | `StoredProfile.service`/`StoredProfile.account` display text stored unchanged; canonicalized via `idnorm-v1` at generation |
| Version fixed | `Vault.content_version` = 1, `StoredProfile.algorithm_version` = 1, `Policy.symbol_set_id` = 1, `Keyfile.format_version` = 1 |
| No plaintext secrets persisted | `GeneratedPassword.value`, passphrase, raw keyfile bytes, and decrypted vault content are never written to persistent storage/logs |

## Field Citation Mapping (for tasks)

Tasks MUST cite constrained fields using exact `data-model.md` `Entity.field` names (e.g., `Vault.generation`, `StoredProfile.profile_version`, `Preferences.clipboard_clear_seconds`, `Policy.length`, `Backup.source_generation`, `Keyfile.integrity_tag`, `GeneratedPassword.value`). A shared implementing task may cite multiple fields. Generic document/entity references, bare field names, and test-only references do not count as field citations.

## Change History

| Version | Date | Change |
|---------|------|--------|
| `1` | 2026-12-04 | Initial data model. |
| `2` | 2026-12-04 | Remediation A1/A2/A7/A11: aligned preference ranges with approved vault schema (clipboard/reveal 0-3600, lock 0-86400), removed duplicate constraints/sections, added `HistorySnapshot`/`Keyfile` entities, normalized field names for exact task citation. |
