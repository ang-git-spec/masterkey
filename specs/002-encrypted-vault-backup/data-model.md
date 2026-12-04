# Data Model: Encrypted Vault, Persistent Profiles, and Encrypted Backup

**Feature**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)
**Created**: 2026-12-03

This document is the canonical source for entity fields and their constraints for Feature
002. Byte-level formats and cryptographic rules are defined in the
[vault, backup, and migration specification](../../docs/vault-and-backup-spec.md) and the
[cryptographic architecture](../../docs/cryptographic-architecture.md); this document names
the fields that implementation tasks must validate.

## Scope note

Feature 002 persists an encrypted vault envelope, encrypted vault content, encrypted backup
envelopes, a separate rollback marker, and local storage paths. Vault content and profile
data exist in plaintext only in memory while the vault is unlocked. Backups contain the
exact encrypted content object and no key material. The rollback marker is unauthenticated
and best-effort. The Feature 001 entities (`Passphrase`, `Keyfile`, `PasswordPolicy`,
`ServiceProfile`, `GeneratedPassword`) remain canonical for passphrase handling, keyfile
verification, policy rules, and deterministic generation; this document names the persisted
vault projection of those entities.

## Entity: VaultEnvelope

The encrypted on-disk vault artifact. Strict UTF-8 JSON with exactly these fields.

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `format` | `str` | Exactly `"MKEYVAULT"` | Identifies the vault format |
| `envelope_version` | `int` | Exactly `1` | `vault-format-v1` |
| `cipher` | `str` | Exactly `"AES-256-GCM"` | Approved AEAD |
| `vault_id` | `str` | 32 lowercase hex characters, generated from 16 random bytes | Stable vault identity; preserved by restore |
| `generation` | `int` | `1 <= generation < 2^32`; increments by exactly one on every ordinary content write; restore sets it above both current and source (FR-038) | Bound prevents encryption-budget reuse |
| `keyfile_id` | `str` | 64 lowercase hex characters; SHA-256 of the exact 144 keyfile bytes | Must equal the loaded keyfile identity |
| `kdf` | `KdfProfile` | Exact object; values must equal the loaded keyfile parameters | Mismatch is a format error |
| `nonce` | `str` | 24 lowercase hex characters (12 bytes) | Fresh random nonce per encryption |
| `ciphertext` | `str` | Standard base64 with padding, without the authentication tag | Decoded size contributes to the 24 MiB file limit |
| `tag` | `str` | 32 lowercase hex characters (16 bytes) | AEAD tag |

Rules:

- Missing, extra, duplicate, mistyped, or out-of-range fields are rejected.
- The file MUST NOT exceed 24 MiB and MUST be rejected before decryption when oversized.
- Strict JSON rejects duplicate keys, non-object roots, `NaN`, `Infinity`, floats where
  integers are required, and unknown fields at any level.
- The associated data is built from these field values, not from JSON text.

## Entity: KdfProfile

The KDF metadata stored in a vault or backup envelope. It mirrors the loaded keyfile's
parameters.

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `id` | `int` | Exactly `1` | Argon2id |
| `version` | `int` | Exactly `19` | Argon2 v1.3 |
| `time_cost` | `int` | `3`–`10` inclusive | Equals `Keyfile.time_cost` |
| `memory_cost` | `int` | `65536`–`1048576` inclusive; multiple of `1024` | Equals `Keyfile.memory_cost` |
| `parallelism` | `int` | `1`–`8` inclusive | Equals `Keyfile.parallelism` |

Rules:

- A mismatch with the loaded keyfile is a format error, not an authentication failure.
- Out-of-range values are rejected before any vault decryption.

## Entity: VaultContent

The decrypted content object. It exists only in memory while unlocked and is never written
in plaintext.

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `content_version` | `int` | Exactly `1` | `vault-content-v1` |
| `vault_id` | `str` | 32 lowercase hex characters; equals the envelope `vault_id` | Consistency check |
| `generation` | `int` | `1 <= generation < 2^32`; equals the envelope `generation` | Consistency check |
| `backup_counter` | `int` | `0 <= backup_counter < 2^32` | Bounds encryptions under `K_backup`; persisting it is a content write that increments `generation` |
| `created_at` | `str` | RFC 3339 UTC, seconds precision: `YYYY-MM-DDTHH:MM:SSZ` | Content creation time |
| `updated_at` | `str` | RFC 3339 UTC, seconds precision; not before `created_at`, and not earlier than the previous `updated_at` | Updated on every successful content write; a backward-clock write is refused |
| `profiles` | `list[StoredProfile]` | At most 10,000 entries; unique `profile_id` values | Ordered as stored |
| `preferences` | `Preferences` | Exact object | Does not affect derivation |

Rules:

- Serialized plaintext MUST NOT exceed 16 MiB.
- Numbers MUST be JSON integers within their documented ranges; booleans are not integers.
- A write whose current time is earlier than the existing `updated_at` MUST fail validation
  and leave the previous artifact intact; the application MUST NOT persist an inconsistent
  timestamp order.
- Any content failure leaves no content available to the user and MUST NOT persist a
  partial change.
- The vault MUST NOT contain the passphrase, raw keyfile bytes, key material, derived keys,
  generated passwords, password history, keyfile authentication tags, arbitrary binary
  blobs, or executable content. `keyfile_id` is permitted.

## Entity: StoredProfile

A persisted service profile. It extends the Feature 001 derivation fields with identity,
timestamps, and bounded history.

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `profile_id` | `str` | Lowercase UUIDv4; unique within the vault | Stable profile identity |
| `service` | `str` | 1–256 code points; no C0, C1, or NUL characters; display text stored as entered | Canonicalized for duplicate detection and generation |
| `account` | `str` | 1–320 code points; no C0, C1, or NUL characters; display text stored as entered | Canonicalized for duplicate detection and generation |
| `policy` | `PolicyRecord` | Valid under `policy-encode-v1` | Stored policy; maps to Feature 001 `PasswordPolicy` |
| `algorithm_version` | `int` | Exactly `1` for `pwdgen-v1` | Changing it changes the generated password |
| `profile_version` | `int` | `>= 1`; starts at `1`; increments by exactly one on a derivation-relevant change | Strictly greater than every history snapshot version |
| `created_at` | `str` | RFC 3339 UTC, seconds precision | Profile creation time |
| `updated_at` | `str` | RFC 3339 UTC, seconds precision; not before `created_at`, and not earlier than the previous `updated_at` | Updated on every profile change; a backward-clock write is refused |
| `history` | `list[HistorySnapshot]` | At most 50 snapshots, ordered oldest first | Empty on creation |

Rules:

- A derivation-relevant change is a change to the canonical service bytes, canonical
  account bytes, canonical policy bytes, or algorithm version.
- The canonical domain is the `idnorm-v1` canonical form of `service`; the allowed
  characters are the enabled category sets under `symbol_set_id = 1` minus `excluded`.
  Neither is stored as a duplicate field. This is the Feature 002 projection of the
  constitution's profile-semantics requirement; custom allowed sets remain deferred.
- A change that does not affect derivation, including a preference change, MUST NOT
  increment `profile_version` or create a history snapshot.
- Removing a profile removes it and its history; version 1.0 retains no deleted profiles.
- Duplicate detection SHOULD compare canonical service and account identifiers and warn
  about likely duplicates; the vault stores display text as entered.

## Entity: HistorySnapshot

A prior derivation-relevant state of a profile.

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `profile_version` | `int` | Strictly increasing across snapshots and lower than the current `StoredProfile.profile_version` | Snapshot version |
| `service` | `str` | Same limits as `StoredProfile.service` | Prior display text |
| `account` | `str` | Same limits as `StoredProfile.account` | Prior display text |
| `policy` | `PolicyRecord` | Same rules as `StoredProfile.policy` | Prior policy |
| `algorithm_version` | `int` | The version in effect for the snapshot; exactly `1` in v1 | Prior algorithm version |
| `updated_at` | `str` | RFC 3339 UTC, seconds precision | Time of the snapshotted state |

Rules:

- Snapshots are appended oldest first; when history is full, the oldest snapshot is dropped
  before the new one is appended.
- History MUST never exceed 50 snapshots per profile.

## Entity: PolicyRecord

The persisted policy object. It is the vault projection of Feature 001 `PasswordPolicy`.

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `length` | `int` | `8`–`128` inclusive | Total output characters |
| `categories` | `dict[str, bool]` | Exactly the keys `upper`, `lower`, `digits`, `symbols`; at least one `true` | Enabled categories |
| `minimums` | `dict[str, int]` | Exactly the same keys; each `0`–`128`; sum ≤ `length`; disabled category exactly `0` | Required count per enabled category |
| `excluded` | `list[str]` | 0–256 entries; each exactly one Unicode scalar value; no C0, C1, NUL, or surrogates; order and duplicates are not derivation-relevant | Canonicalized by deduplication and sorting |

Rules:

- Every enabled category must have a non-empty allowed set after exclusions.
- Every minimum must be ≤ the size of its allowed set.
- Invalid policies are rejected; there is no clamping or silent repair.
- `symbol_set_id` is not serialized: `vault-content-v1` has exactly one approved symbol set,
  so loading maps the record to Feature 001 `PasswordPolicy` with `symbol_set_id = 1`. This
  is the schema-level implied constant, not a substituted default for an invalid field.

## Entity: Preferences

User settings stored in vault content. They never affect password derivation.

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `clipboard_clear_seconds` | `int` | `0`–`3600`; default `30`; `0` disables automatic clearing | Clipboard behavior belongs to a later UI feature |
| `lock_timeout_seconds` | `int` | `0`–`86400`; default `300`; `0` disables idle locking | Session-lock mechanics belong to a later UI feature |
| `reveal_timeout_seconds` | `int` | `0`–`3600`; default `15`; `0` requires manual hide | Secret-reveal behavior belongs to a later UI feature |

Rules:

- Missing preference fields may receive the documented default only when the field is
  absent from an otherwise valid content object; present invalid values are rejected.
- Changing a preference MUST NOT increment any profile version or change a password.

## Entity: BackupEnvelope

The encrypted backup artifact. Strict UTF-8 JSON with exactly these fields.

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `format` | `str` | Exactly `"MKEYBACKUP"` | Identifies the backup format |
| `envelope_version` | `int` | Exactly `1` | `backup-format-v1` |
| `cipher` | `str` | Exactly `"AES-256-GCM"` | Approved AEAD |
| `backup_id` | `str` | 32 lowercase hex characters, generated from 16 random bytes | Backup identity and filename component |
| `created_unix` | `int` | Unix seconds, `>= 0` | Authenticated metadata |
| `source` | `BackupSource` | Exact object | Source vault identity and generation |
| `keyfile_id` | `str` | 64 lowercase hex characters | Must equal the loaded keyfile identity |
| `kdf` | `KdfProfile` | Exact object; values must equal the loaded keyfile parameters | Same schema as the vault |
| `nonce` | `str` | 24 lowercase hex characters (12 bytes) | Fresh random nonce per encryption |
| `ciphertext` | `str` | Standard base64 with padding, without the tag | Exact encrypted vault content |
| `tag` | `str` | 32 lowercase hex characters (16 bytes) | AEAD tag |

Rules:

- Missing, extra, duplicate, mistyped, or out-of-range fields are rejected.
- The backup MUST NOT contain keyfile bytes, key material, the passphrase, or generated
  passwords.
- `created_unix` and `source` are authenticated metadata but are not encrypted; they reveal
  approximate backup time, source vault identity, and source generation, which is accepted
  metadata leakage.

## Entity: BackupSource

The source-vault metadata inside a backup envelope.

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `vault_id` | `str` | 32 lowercase hex characters | Must equal the decrypted content `vault_id` |
| `generation` | `int` | `1 <= generation < 2^32` | Must equal the decrypted content `generation` |

## Entity: RollbackMarker

A separate, unauthenticated local record used only for a best-effort stale-vault warning.

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `marker_version` | `int` | Exactly `1` | Marker format version |
| `vault_id` | `str` | 32 lowercase hex characters | Vault identity last accepted |
| `generation` | `int` | `1 <= generation < 2^32` | Last accepted generation |
| `updated_unix` | `int` | Unix seconds, `>= 0` | Last marker update |

Rules:

- The marker is not authenticated and can be altered or deleted by an attacker with
  filesystem access. It MUST NOT be described as rollback protection.
- A missing or different-`vault_id` marker makes no rollback claim and is initialized only
  after a successful open.
- A matching marker with a lower vault generation triggers a warning and requires explicit
  confirmation; declining aborts the open.

## Entity: VaultPaths

The resolved local storage locations. Paths are never derived from service or account
identifiers.

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `vault_path` | `Path` | Ends with `masterkey/vault.mkvault` under the data directory | Current vault |
| `prior_copy_path` | `Path` | `vault.mkvault.bak` beside the vault | Last valid pre-write copy |
| `backup_dir` | `Path` | `masterkey/backups` under the data directory; mode `0700` | Backup destination |
| `marker_path` | `Path` | `masterkey/last-seen.json` under the state directory | Best-effort marker |
| `lock_path` | `Path` | `vault.lock` beside the vault | Advisory lock file |
| `pre_restore_path` | `Path` | `vault.mkvault.pre-restore` beside the vault | Pre-restore copy |
| `pre_migration_template` | `str` | `vault.mkvault.pre-migration-v{N}` beside the vault | Pre-migration copy pattern |

Rules:

- Files are created with mode `0600`; directories are created with mode `0700`.
- Broader permissions on an existing file produce a warning and an offer to fix; the
  system MUST NOT silently change permissions on files it did not create.
- The user may choose another local data directory, but the relative names above remain.

## Entity: BackupInfo

The non-secret result of a successful backup creation or verification.

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `backup_id` | `str` | 32 lowercase hex characters | Matches the backup envelope |
| `path` | `Path` | Local path to the backup file | Never derived from service or account identifiers |
| `created_unix` | `int` | Unix seconds, `>= 0` | Matches the backup envelope |
| `source_vault_id` | `str` | 32 lowercase hex characters | Matches the `source` object |
| `source_generation` | `int` | `1 <= generation < 2^32` | Matches the `source` object |

Rules:

- The result never contains plaintext, key material, the passphrase, or generated
  passwords.
- Reporting a backup location, time, and source generation is permitted.

## Relationships

- One `VaultEnvelope` decrypts to exactly one `VaultContent`.
- `VaultContent.vault_id` and `VaultContent.generation` must equal the envelope values.
- One `VaultContent` contains zero or more `StoredProfile` values; each `StoredProfile`
  contains zero or more `HistorySnapshot` values.
- One `BackupEnvelope` decrypts to exactly one `VaultContent`; its `BackupSource` must
  equal that content's `vault_id` and `generation`.
- One `RollbackMarker` refers to one vault identity and generation and is not part of the
  encrypted vault.
- One `VaultPaths` resolves the vault, prior copy, backup directory, marker, lock, and
  recovery copies.

## State transitions

### Vault lifecycle

1. Create: verify both secrets, generate `vault_id`, set `generation = 1`,
   `backup_counter = 0`, default preferences, empty profiles, and current timestamps;
   encrypt, write atomically, re-read and validate, then initialize the marker.
2. Unlock: follow the approved unlock order; on a stale-generation marker, warn and require
   confirmation; initialize or update the marker only after a successful open.
3. Mutate: apply the change in memory, increment `generation` by exactly one, update
   `updated_at`, validate the complete content, encrypt with a fresh nonce, write
   atomically, re-read and validate, then update the marker. Persisting `backup_counter`
   during backup creation is a content write and follows this same rule: it increments
   `generation` by exactly one and updates `updated_at` before the backup envelope records
   `source.generation`.
4. Restore: preserve the current vault as `vault.mkvault.pre-restore`, set
   `generation = max(current, source) + 1`, keep the current `vault_id`, set `updated_at`
   to now provided it is not earlier than the previous value (otherwise the restore is
   refused), keep `backup_counter = max(current, backup)`, write atomically, re-read and
   validate, and update the marker.
5. Migration: retain the pre-migration artifact, transform in memory, write and validate
   the new artifact, and keep the pre-migration copy until the user confirms success.

### Profile lifecycle

1. Create with `profile_version = 1` and empty history.
2. A derivation-relevant change increments `profile_version` by exactly one, appends the
   prior state as a snapshot, and updates `updated_at`.
3. If history holds 50 snapshots, drop the oldest before appending the new one.
4. A preference-only change updates `updated_at` only if the content changes; it never
   increments a profile version or creates a snapshot.
5. Remove deletes the profile and its history.

## Constrained field index

Every field below has an explicit constraint and MUST be cited by at least one implementing
task in [tasks.md](tasks.md).

| Entity.field | Constraint summary |
|---|---|
| `VaultEnvelope.format` | exactly `MKEYVAULT` |
| `VaultEnvelope.envelope_version` | exactly 1 |
| `VaultEnvelope.cipher` | exactly `AES-256-GCM` |
| `VaultEnvelope.vault_id` | 32 lowercase hex, 16 random bytes |
| `VaultEnvelope.generation` | 1–(2^32−1), increments by one |
| `VaultEnvelope.keyfile_id` | 64 lowercase hex, SHA-256 of the 144 keyfile bytes |
| `VaultEnvelope.kdf` | exact `KdfProfile`, equals keyfile parameters |
| `VaultEnvelope.nonce` | 24 lowercase hex, 12 bytes, fresh |
| `VaultEnvelope.ciphertext` | base64 without tag, within 24 MiB file |
| `VaultEnvelope.tag` | 32 lowercase hex, 16 bytes |
| `KdfProfile.id` | exactly 1 |
| `KdfProfile.version` | exactly 19 |
| `KdfProfile.time_cost` | 3–10 |
| `KdfProfile.memory_cost` | 65536–1048576, multiple of 1024 |
| `KdfProfile.parallelism` | 1–8 |
| `VaultContent.content_version` | exactly 1 |
| `VaultContent.vault_id` | 32 lowercase hex, equals envelope |
| `VaultContent.generation` | 1–(2^32−1), equals envelope |
| `VaultContent.backup_counter` | 0–(2^32−1) |
| `VaultContent.created_at` | RFC 3339 UTC seconds |
| `VaultContent.updated_at` | RFC 3339 UTC seconds, not before `created_at` or the previous `updated_at` |
| `VaultContent.profiles` | at most 10,000, unique IDs |
| `VaultContent.preferences` | valid `Preferences` |
| `StoredProfile.profile_id` | lowercase UUIDv4, unique |
| `StoredProfile.service` | 1–256 code points, no C0/C1/NUL |
| `StoredProfile.account` | 1–320 code points, no C0/C1/NUL |
| `StoredProfile.policy` | valid `PolicyRecord` |
| `StoredProfile.algorithm_version` | exactly 1 |
| `StoredProfile.profile_version` | ≥ 1, increments by one |
| `StoredProfile.created_at` | RFC 3339 UTC seconds |
| `StoredProfile.updated_at` | RFC 3339 UTC seconds, not before `created_at` or the previous `updated_at` |
| `StoredProfile.history` | at most 50, oldest first |
| `HistorySnapshot.profile_version` | strictly increasing, below current |
| `HistorySnapshot.service` | 1–256 code points, no C0/C1/NUL |
| `HistorySnapshot.account` | 1–320 code points, no C0/C1/NUL |
| `HistorySnapshot.policy` | valid `PolicyRecord` |
| `HistorySnapshot.algorithm_version` | exactly 1 in v1 (the version in effect for the snapshot) |
| `HistorySnapshot.updated_at` | RFC 3339 UTC seconds |
| `PolicyRecord.length` | 8–128 |
| `PolicyRecord.categories` | four keys, at least one true |
| `PolicyRecord.minimums` | four keys, 0–128, sum ≤ length, disabled = 0 |
| `PolicyRecord.excluded` | 0–256 single code points, no C0/C1/NUL/surrogates |
| `Preferences.clipboard_clear_seconds` | 0–3600, default 30 |
| `Preferences.lock_timeout_seconds` | 0–86400, default 300 |
| `Preferences.reveal_timeout_seconds` | 0–3600, default 15 |
| `BackupEnvelope.format` | exactly `MKEYBACKUP` |
| `BackupEnvelope.envelope_version` | exactly 1 |
| `BackupEnvelope.cipher` | exactly `AES-256-GCM` |
| `BackupEnvelope.backup_id` | 32 lowercase hex, 16 random bytes |
| `BackupEnvelope.created_unix` | Unix seconds, ≥ 0 |
| `BackupEnvelope.source` | valid `BackupSource` |
| `BackupEnvelope.keyfile_id` | 64 lowercase hex |
| `BackupEnvelope.kdf` | exact `KdfProfile` |
| `BackupEnvelope.nonce` | 24 lowercase hex, 12 bytes, fresh |
| `BackupEnvelope.ciphertext` | base64 without tag, exact content |
| `BackupEnvelope.tag` | 32 lowercase hex, 16 bytes |
| `BackupSource.vault_id` | 32 lowercase hex, equals content |
| `BackupSource.generation` | 1–(2^32−1), equals content |
| `RollbackMarker.marker_version` | exactly 1 |
| `RollbackMarker.vault_id` | 32 lowercase hex |
| `RollbackMarker.generation` | 1–(2^32−1) |
| `RollbackMarker.updated_unix` | Unix seconds, ≥ 0 |
| `VaultPaths.vault_path` | XDG data path ending in `masterkey/vault.mkvault` |
| `VaultPaths.prior_copy_path` | `vault.mkvault.bak` beside the vault |
| `VaultPaths.backup_dir` | `masterkey/backups`, mode 0700 |
| `VaultPaths.marker_path` | XDG state path `masterkey/last-seen.json` |
| `VaultPaths.lock_path` | `vault.lock` beside the vault |
| `VaultPaths.pre_restore_path` | `vault.mkvault.pre-restore` |
| `VaultPaths.pre_migration_template` | `vault.mkvault.pre-migration-v{N}` |
| `BackupInfo.backup_id` | 32 lowercase hex |
| `BackupInfo.path` | local path, not identifier-derived |
| `BackupInfo.created_unix` | Unix seconds, ≥ 0 |
| `BackupInfo.source_vault_id` | 32 lowercase hex |
| `BackupInfo.source_generation` | 1–(2^32−1) |

## Cross-schema mapping notes

- **Feature 001 `ServiceProfile`**: The vault stores `StoredProfile` and constructs a
  Feature 001 `ServiceProfile` only for generation. The mapping copies `service`,
  `account`, `policy`, `algorithm_version`, and `profile_version`; `profile_id`,
  timestamps, and history remain vault-only fields.
- **Canonical domain and allowed characters**: The constitution's profile "canonical
  domain" is the `idnorm-v1` canonical form of `service`, and its "allowed characters" are
  the enabled category sets under `symbol_set_id = 1` minus `excluded`. Both are derived at
  generation time and are not separate persisted fields; `StoredProfile` stores the display
  text and the policy. Custom allowed sets and per-category maximums remain deferred to a
  later approved feature.
- **Policy symbol set**: `PolicyRecord` omits `symbol_set_id`; loading supplies the
  approved v1 value `1`. This is a schema-level implied constant.
- **Timestamps**: Vault content, profile, and history timestamps use RFC 3339 UTC with
  seconds precision. Envelope and associated-data timestamps use Unix seconds.
- **Generation and counter bounds**: Both are unsigned 32-bit values with an exclusive
  upper bound of `2^32`. A write, backup, or restore that would reach the bound is refused.

## Deferred and out-of-scope entities

The following are intentionally outside Feature 002 or belong to a later feature:

- User-interface layout, clipboard contents, and session-lock state.
- Automatic backup scheduling, retention, pruning, and cloud or multi-device sync.
- Multi-user shared vaults and per-user access control.
- SQLite or any database representation.
- Password history, generated-password storage, and import/export profile formats beyond
  the in-vault schema.
- Real credentials, real keyfiles, real vaults, and production secrets in tests or
  documentation.
