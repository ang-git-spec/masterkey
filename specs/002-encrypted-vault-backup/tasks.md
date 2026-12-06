# Tasks: Encrypted Vault, Persistent Profiles, and Encrypted Backup

**Input**: Design documents from `/specs/002-encrypted-vault-backup/`
**Prerequisites**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md),
[data-model.md](data-model.md), [contracts/](contracts/), [quickstart.md](quickstart.md)

**Tests**: The MasterKey constitution (Principle VI) mandates test-first work, committed
vectors, negative tests, and failure-path coverage. Test tasks below are required, not
optional. Write each failing test before the implementation task it validates.

**Organization**: Tasks are grouped by user story so each story can be implemented and
validated independently after the shared foundation.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependency on an incomplete task)
- **[Story]**: `US1`, `US2`, `US3`, `US4`, or `US5` for story phases only
- Every task names an exact file path
- Every task that implements a constrained field cites `data-model.md` and the exact
  `Entity.field` it enforces

## Path Conventions

Single Python library/service layer: `src/masterkey/` and `tests/` at repository root.
No GUI, clipboard, session-lock, network, database, or cloud module is created by this
feature.

## Phase 1: Setup (Shared Infrastructure)

- [x] T001 Create the vault and backup package and test tree from plan.md: `src/masterkey/vault/`, `src/masterkey/backup/`, `tests/unit/`, `tests/integration/`, `tests/vectors/v1/vault/`, `tests/vectors/v1/backup/`, and `tests/vectors/tools/`; add only empty `__init__.py` placeholders and no application logic. Record that UI layout, clipboard mechanics, and session-lock mechanics are out of scope per `spec.md` FR-050.
- [x] T002 Extend the single authoritative `src/masterkey/constants.py` with the approved vault/backup labels (`MasterKey/v1/vault-encryption`, `MasterKey/v1/backup-encryption`, `MasterKey/v1/vault-aad`, `MasterKey/v1/backup-aad`), version identifiers, 91-byte and 116-byte AAD lengths, 24 MiB file limit, 16 MiB content limit, profile/history/exclusion limits, and generation/counter bounds; do not create a separate vault or backup constants module, per the constitution's single-authoritative-location rule and plan.md; cite `data-model.md` (`VaultEnvelope.format`, `VaultEnvelope.envelope_version`, `VaultEnvelope.cipher`, `VaultContent.content_version`, `BackupEnvelope.format`, `BackupEnvelope.envelope_version`, `BackupEnvelope.cipher`, `RollbackMarker.marker_version`).
- [x] T003 Extend `src/masterkey/errors.py` with `VaultFormatError`, `VaultAuthenticationError`, `VaultContentError`, `RollbackWarning`, `BackupFormatError`, `BackupAuthenticationError`, and `BackupContentError`, each with a stable code and the fixed non-secret message from spec FR-046; reuse `UnsupportedVersionError` and `StorageError`; add a fixed "vault is in use" storage code and assert that no message accepts identifiers, nonces, offsets, plaintext, or key material.
- [x] T004 [P] Extend `.github/workflows/ci.yml` to run the vault/backup unit, integration, and vector suites with the 90% project line coverage gate and 100% branch coverage for `src/masterkey/vault/` and `src/masterkey/backup/`, plus Ruff, mypy strict, `pip-audit`, and `detect-secrets`.
- [x] T005 [P] Confirm `.gitignore` protects `*.mkvault`, `*.mkvault.bak`, `*.mkvault.pre-restore`, `*.mkvault.pre-migration-v*`, `*.mkbackup`, `last-seen.json`, `vault.lock`, `.vault.tmp.*`, keyfiles, and temporary backups; add only missing patterns and no unrelated entries.
- [x] T006 Create `tests/vectors/tools/reference_vault.py` as a standalone reference implementation of the 91-byte and 116-byte AAD builders, AES-256-GCM known-answer encryption/decryption, and strict envelope/content serialization; it MUST NOT import `src/masterkey` and MUST use synthetic data only.

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Shared strict JSON, AAD, crypto, content, profile, storage, marker, migration,
and backup-envelope modules required by every user story.

- [x] T007 [P] Write failing tests in `tests/unit/test_vault_aad.py` and `tests/unit/test_backup_aad.py` for the exact 91-byte and 116-byte layouts, field order, width, endianness, label bytes, length assertions, and rejection of mismatched or missing inputs; cite `data-model.md` (`VaultEnvelope.envelope_version`, `VaultEnvelope.vault_id`, `VaultEnvelope.generation`, `VaultEnvelope.keyfile_id`, `VaultEnvelope.kdf`, `KdfProfile.id`, `KdfProfile.version`, `KdfProfile.time_cost`, `KdfProfile.memory_cost`, `KdfProfile.parallelism`, `BackupEnvelope.envelope_version`, `BackupEnvelope.backup_id`, `BackupEnvelope.created_unix`, `BackupEnvelope.source`, `BackupEnvelope.keyfile_id`, `BackupEnvelope.kdf`, `BackupSource.vault_id`, `BackupSource.generation`).
- [x] T008 Implement `src/masterkey/vault/aad.py` with `build_vault_aad` and `build_backup_aad`, fixed-width `struct.pack` fields, label constants, and explicit 91/116-byte length assertions per `data-model.md` (`VaultEnvelope.envelope_version`, `VaultEnvelope.vault_id`, `VaultEnvelope.generation`, `VaultEnvelope.keyfile_id`, `VaultEnvelope.kdf`, `KdfProfile.id`, `KdfProfile.version`, `KdfProfile.time_cost`, `KdfProfile.memory_cost`, `KdfProfile.parallelism`, `BackupEnvelope.envelope_version`, `BackupEnvelope.backup_id`, `BackupEnvelope.created_unix`, `BackupEnvelope.source`, `BackupEnvelope.keyfile_id`, `BackupEnvelope.kdf`, `BackupSource.vault_id`, `BackupSource.generation`).
- [x] T009 [P] Write failing tests in `tests/unit/test_vault_crypto.py` for `K_vault` and `K_backup` length, distinctness from each other and from Feature 001 generation keys, AES-256-GCM round trips, fresh 12-byte nonces, nonce-source failure (CSPRNG error) and duplicate-nonce detection aborting encryption with no envelope written, tag-before-plaintext behavior, wrong-key/wrong-AAD/tampered-tag failures, and known-answer vectors; cite `data-model.md` (`VaultEnvelope.nonce`, `VaultEnvelope.ciphertext`, `VaultEnvelope.tag`, `BackupEnvelope.nonce`, `BackupEnvelope.ciphertext`, `BackupEnvelope.tag`).
- [x] T010 Implement `src/masterkey/vault/crypto.py` with `derive_vault_key`, `derive_backup_key`, `encrypt_vault_content`, `decrypt_vault_content`, `encrypt_backup_content`, and `decrypt_backup_content`, using the existing HKDF helper, `secrets.token_bytes(12)`, and `AESGCM`; never parse plaintext before authentication and never reuse a nonce; cite `data-model.md` (`VaultEnvelope.nonce`, `VaultEnvelope.ciphertext`, `VaultEnvelope.tag`, `BackupEnvelope.nonce`, `BackupEnvelope.ciphertext`, `BackupEnvelope.tag`).
- [x] T011 [P] Write failing tests in `tests/unit/test_vault_json_strict.py` for duplicate keys, non-object roots, `NaN`, `Infinity`, floats and booleans where integers are required, unknown fields at any level, invalid hex/base64, trailing data, UTF-8 failures, and size-bound rejection; cite `data-model.md` (`VaultContent.content_version`, `BackupEnvelope.envelope_version`).
- [x] T012 Implement `src/masterkey/vault/json_strict.py` with strict parse/serialize helpers, duplicate-key detection, non-finite rejection, integer-only enforcement, allowlist validation hooks, and standard-base64 decoding; no schema library and no new dependency.
- [x] T013 [P] Write failing tests in `tests/unit/test_vault_envelope.py` for every vault envelope field, `kdf` equality with the keyfile, format/version/cipher refusal, generation range, hex/base64 syntax, unknown fields, and 24 MiB rejection; cite `data-model.md` (`VaultEnvelope.format`, `VaultEnvelope.envelope_version`, `VaultEnvelope.cipher`, `VaultEnvelope.vault_id`, `VaultEnvelope.generation`, `VaultEnvelope.keyfile_id`, `VaultEnvelope.kdf`, `VaultEnvelope.nonce`, `VaultEnvelope.ciphertext`, `VaultEnvelope.tag`, `KdfProfile.id`, `KdfProfile.version`, `KdfProfile.time_cost`, `KdfProfile.memory_cost`, `KdfProfile.parallelism`).
- [x] T014 Implement `src/masterkey/vault/envelope.py` with `VaultEnvelope` parse/serialize/validate, strict field allowlists, keyfile identity and KDF equality checks, and explicit `UnsupportedVersionError`/`VaultFormatError` mapping; cite `data-model.md` (`VaultEnvelope.format`, `VaultEnvelope.envelope_version`, `VaultEnvelope.cipher`, `VaultEnvelope.vault_id`, `VaultEnvelope.generation`, `VaultEnvelope.keyfile_id`, `VaultEnvelope.kdf`, `VaultEnvelope.nonce`, `VaultEnvelope.ciphertext`, `VaultEnvelope.tag`, `KdfProfile.id`, `KdfProfile.version`, `KdfProfile.time_cost`, `KdfProfile.memory_cost`, `KdfProfile.parallelism`).
- [x] T015 [P] Write failing tests in `tests/unit/test_vault_content.py`, `tests/unit/test_vault_profile_store.py`, and `tests/unit/test_vault_preferences.py` for every content, profile, history, policy, preference, limit, timestamp, identifier, UUID, and rejection rule, including a write whose `updated_at` would be earlier than the value it replaces (backward clock) and therefore fails validation; cite `data-model.md` (`VaultContent.content_version`, `VaultContent.vault_id`, `VaultContent.generation`, `VaultContent.backup_counter`, `VaultContent.created_at`, `VaultContent.updated_at`, `VaultContent.profiles`, `VaultContent.preferences`, `StoredProfile.profile_id`, `StoredProfile.service`, `StoredProfile.account`, `StoredProfile.policy`, `StoredProfile.algorithm_version`, `StoredProfile.profile_version`, `StoredProfile.created_at`, `StoredProfile.updated_at`, `StoredProfile.history`, `HistorySnapshot.profile_version`, `HistorySnapshot.service`, `HistorySnapshot.account`, `HistorySnapshot.policy`, `HistorySnapshot.algorithm_version`, `HistorySnapshot.updated_at`, `PolicyRecord.length`, `PolicyRecord.categories`, `PolicyRecord.minimums`, `PolicyRecord.excluded`, `Preferences.clipboard_clear_seconds`, `Preferences.lock_timeout_seconds`, `Preferences.reveal_timeout_seconds`).
- [x] T016 Implement `src/masterkey/vault/content.py` with `VaultContent`, `StoredProfile`, `HistorySnapshot`, `PolicyRecord`, and `Preferences`, enforcing every constraint in `data-model.md`, including monotonic `updated_at` (never earlier than the value it replaces, so a backward-clock write is refused) (`VaultContent.content_version`, `VaultContent.vault_id`, `VaultContent.generation`, `VaultContent.backup_counter`, `VaultContent.created_at`, `VaultContent.updated_at`, `VaultContent.profiles`, `VaultContent.preferences`, `StoredProfile.profile_id`, `StoredProfile.service`, `StoredProfile.account`, `StoredProfile.policy`, `StoredProfile.algorithm_version`, `StoredProfile.profile_version`, `StoredProfile.created_at`, `StoredProfile.updated_at`, `StoredProfile.history`, `HistorySnapshot.profile_version`, `HistorySnapshot.service`, `HistorySnapshot.account`, `HistorySnapshot.policy`, `HistorySnapshot.algorithm_version`, `HistorySnapshot.updated_at`, `PolicyRecord.length`, `PolicyRecord.categories`, `PolicyRecord.minimums`, `PolicyRecord.excluded`, `Preferences.clipboard_clear_seconds`, `Preferences.lock_timeout_seconds`, `Preferences.reveal_timeout_seconds`); map `PolicyRecord` to Feature 001 `PasswordPolicy` with the schema-level implied `symbol_set_id = 1`; never partially load or substitute defaults for present invalid values.
- [x] T017 [P] Write failing tests in `tests/unit/test_vault_profile_store.py` for add/update/remove, derivation-relevant versus preference-only changes, exact `profile_version` increments, history ordering and 50-snapshot eviction, 10,000-profile refusal, canonical duplicate warning, algorithm-version change, and removal of history; cite `data-model.md` (`VaultContent.profiles`, `StoredProfile.profile_version`, `StoredProfile.updated_at`, `StoredProfile.history`, `StoredProfile.algorithm_version`, `HistorySnapshot.profile_version`, `HistorySnapshot.service`, `HistorySnapshot.account`, `HistorySnapshot.policy`, `HistorySnapshot.algorithm_version`, `HistorySnapshot.updated_at`).
- [x] T018 Implement `src/masterkey/vault/profile_store.py` with profile CRUD, derivation-relevant change detection using Feature 001 canonical bytes, bounded history with oldest-first eviction, 10,000-profile limit, canonical duplicate warning, and removal semantics; cite `data-model.md` (`VaultContent.profiles`, `StoredProfile.profile_version`, `StoredProfile.updated_at`, `StoredProfile.history`, `StoredProfile.algorithm_version`, `HistorySnapshot.profile_version`, `HistorySnapshot.service`, `HistorySnapshot.account`, `HistorySnapshot.policy`, `HistorySnapshot.algorithm_version`, `HistorySnapshot.updated_at`).
- [x] T019 [P] Write failing tests in `tests/unit/test_vault_storage.py` for XDG resolution and fallbacks, `0600`/`0700` creation, exclusive locking, lock contention, `.vault.tmp.<16 hex>` naming, atomic rename steps, directory `fsync`, `.bak` retention, temporary cleanup, and broader-permission warning behavior; cite `data-model.md` (`VaultPaths.vault_path`, `VaultPaths.prior_copy_path`, `VaultPaths.backup_dir`, `VaultPaths.marker_path`, `VaultPaths.lock_path`, `VaultPaths.pre_restore_path`, `VaultPaths.pre_migration_template`).
- [x] T020 Implement `src/masterkey/vault/storage.py` with `VaultPaths.from_environment`, private-directory creation, `acquire_vault_lock`, `atomic_write_vault`, `atomic_write_backup`, prior-copy retention, temporary cleanup, permission warning/fix support, and the fixed "vault is in use" failure; cite `data-model.md` (`VaultPaths.vault_path`, `VaultPaths.prior_copy_path`, `VaultPaths.backup_dir`, `VaultPaths.marker_path`, `VaultPaths.lock_path`, `VaultPaths.pre_restore_path`, `VaultPaths.pre_migration_template`).
- [x] T021 [P] Write failing tests in `tests/unit/test_vault_marker.py` for marker parse/serialize, missing marker, equal/newer/older generation, different `vault_id`, initialization only after a successful open, and the explicit best-effort non-claim; cite `data-model.md` (`RollbackMarker.marker_version`, `RollbackMarker.vault_id`, `RollbackMarker.generation`, `RollbackMarker.updated_unix`).
- [x] T022 Implement `src/masterkey/vault/marker.py` with `RollbackMarker` strict read/write and comparison helpers; return a fixed `RollbackWarning` on a stale matching vault and make no claim for a missing or different-identity marker; cite `data-model.md` (`RollbackMarker.marker_version`, `RollbackMarker.vault_id`, `RollbackMarker.generation`, `RollbackMarker.updated_unix`).
- [x] T023 [P] Write failing tests in `tests/unit/test_vault_migration.py` for the approved version registry, unknown-version refusal, downgrade refusal, explicit confirmation, in-memory transform, pre-migration retention, no in-place source modification, and preservation of vault identity, profile identifiers, versions, and history; cite `data-model.md` (`VaultEnvelope.envelope_version`, `VaultContent.content_version`, `BackupEnvelope.envelope_version`, `VaultPaths.pre_migration_template`).
- [x] T024 Implement `src/masterkey/vault/migration.py` with the approved version registry, `MigrationPlan`, explicit migration pipeline, pre-migration copy, unknown-version rejection, and downgrade refusal; include a clearly labelled test-only older fixture path that is never accepted by a production reader; cite `data-model.md` (`VaultEnvelope.envelope_version`, `VaultContent.content_version`, `BackupEnvelope.envelope_version`, `VaultPaths.pre_migration_template`).
- [x] T025 [P] Write failing tests in `tests/unit/test_backup_envelope.py` for every backup envelope field, `source` consistency, `kdf` equality, format/version/cipher refusal, `created_unix` range, hex/base64 syntax, unknown fields, tamper, swap, and size limits; cite `data-model.md` (`BackupEnvelope.format`, `BackupEnvelope.envelope_version`, `BackupEnvelope.cipher`, `BackupEnvelope.backup_id`, `BackupEnvelope.created_unix`, `BackupEnvelope.source`, `BackupEnvelope.keyfile_id`, `BackupEnvelope.kdf`, `BackupEnvelope.nonce`, `BackupEnvelope.ciphertext`, `BackupEnvelope.tag`, `BackupSource.vault_id`, `BackupSource.generation`, `KdfProfile.id`, `KdfProfile.version`, `KdfProfile.time_cost`, `KdfProfile.memory_cost`, `KdfProfile.parallelism`).
- [x] T026 Implement `src/masterkey/backup/envelope.py` with `BackupEnvelope` and `BackupSource` parse/serialize/validate, strict field allowlists, keyfile/KDF equality checks, and explicit error mapping; cite `data-model.md` (`BackupEnvelope.format`, `BackupEnvelope.envelope_version`, `BackupEnvelope.cipher`, `BackupEnvelope.backup_id`, `BackupEnvelope.created_unix`, `BackupEnvelope.source`, `BackupEnvelope.keyfile_id`, `BackupEnvelope.kdf`, `BackupEnvelope.nonce`, `BackupEnvelope.ciphertext`, `BackupEnvelope.tag`, `BackupSource.vault_id`, `BackupSource.generation`, `KdfProfile.id`, `KdfProfile.version`, `KdfProfile.time_cost`, `KdfProfile.memory_cost`, `KdfProfile.parallelism`).

**Checkpoint**: Foundation ready. User stories may proceed once the foundational tests pass.

## Phase 3: User Story 1 — Create and unlock an encrypted local vault (P1) 🎯 MVP

**Goal**: Create a vault with the correct two secrets, reopen and unlock it, and reject
wrong secrets, tampering, oversized files, and unknown versions without revealing content.

**Independent Test**: Create a vault, close the application, reopen it, and confirm the
content matches. Repeat with a wrong passphrase, a wrong keyfile, and a single altered byte;
confirm no content is returned. Confirm generation still succeeds when no vault exists.

- [x] T027 [P] [US1] Write `tests/integration/test_vault_lifecycle.py` covering create, close, reopen, unlock, wrong passphrase, wrong keyfile, tampered nonce/ciphertext/tag/AAD-bound metadata, oversized file, unsupported envelope/content version, and no-vault generation; assert generic authentication failures and no plaintext.
- [x] T028 [US1] Implement `src/masterkey/vault/service.py` with `VaultSession.create` and `VaultSession.unlock`, following the approved unlock order, deriving `K_vault` only after verification, validating envelope and content consistency, re-reading and validating after every write, and updating the marker only after success; cite `data-model.md` (`VaultEnvelope.generation`, `VaultContent.vault_id`, `VaultContent.generation`, `VaultContent.created_at`, `VaultContent.updated_at`).
- [x] T029 [US1] Implement the `VaultSession` public surface and export only the approved vault/backup API from `src/masterkey/vault/__init__.py` and `src/masterkey/__init__.py`; ensure no raw key, nonce, or internal decryption helper is importable; implement `lock()` with best-effort clearing and no guaranteed-erasure claim.
- [x] T030 [P] [US1] Write `tests/integration/test_vault_secret_canaries.py` and `tests/integration/test_vault_offline.py` to assert that synthetic passphrases, raw keyfile bytes, derived keys, decrypted content, and generated passwords never appear in envelopes, logs, exception text, marker files, temporary files, or the repository tree, and that vault operations make zero outbound connection attempts.
- [x] T031 [US1] Add create/unlock cases to `tests/integration/test_vault_permissions.py` and `tests/integration/test_vault_fault_injection.py` for `0600` files, `0700` directories, lock contention, interrupted create, and interrupted unlock; cite `data-model.md` (`VaultPaths.vault_path`, `VaultPaths.lock_path`).
- [x] T032 [US1] Implement the missing-vault and unavailable-vault behavior in `src/masterkey/vault/service.py`: a valid two-secret pair with no vault MUST allow password generation and MUST NOT be reported as an authentication failure; a missing vault is recoverable only when a prior copy or backup exists.

## Phase 4: User Story 2 — Persist service profiles with bounded history (P2)

**Goal**: Add, edit, remove, and generate from stored profiles; keep a bounded history of
derivation-relevant changes; warn about likely duplicates; enforce profile and policy limits.

**Independent Test**: Add several profiles, restart, confirm all are present. Edit one
repeatedly and confirm `profile_version` increases, previous values appear in history, and
no more than 50 snapshots are kept. Confirm a preference-only change creates no snapshot.

- [x] T033 [P] [US2] Write `tests/integration/test_vault_profile_persistence.py` covering add, restart, repeated derivation-relevant edits, history ordering and 50-snapshot eviction, preference-only change, 10,000-profile refusal, canonical duplicate warning, policy limits, removal, and generation from stored policy.
- [x] T034 [US2] Wire profile persistence into `src/masterkey/vault/service.py`: `add_profile`, `update_profile`, `remove_profile`, and `save` apply the change in memory, increment `generation` by exactly one, update `updated_at`, write atomically, re-read and validate, and update the marker; cite `data-model.md` (`VaultContent.profiles`, `VaultContent.generation`, `VaultContent.updated_at`, `StoredProfile.updated_at`, `StoredProfile.profile_version`, `StoredProfile.history`, `HistorySnapshot.profile_version`).
- [x] T035 [P] [US2] Write `tests/unit/test_vault_preferences.py` for defaults, every range boundary, non-derivation behavior, and rejection of present invalid values; cite `data-model.md` (`Preferences.clipboard_clear_seconds`, `Preferences.lock_timeout_seconds`, `Preferences.reveal_timeout_seconds`).
- [x] T036 [US2] Implement `VaultSession.set_preferences` and the preference validation path in `src/masterkey/vault/content.py`; a preference-only change MUST NOT increment any profile version or create a history snapshot; cite `data-model.md` (`Preferences.clipboard_clear_seconds`, `Preferences.lock_timeout_seconds`, `Preferences.reveal_timeout_seconds`, `StoredProfile.profile_version`, `StoredProfile.history`).
- [x] T037 [US2] Implement stored-profile generation in `src/masterkey/vault/service.py`: map `StoredProfile` to Feature 001 `ServiceProfile`, preserve `algorithm_version`, call `generate_password`, and keep generation available when the vault file is unavailable; cite `data-model.md` (`StoredProfile.policy`, `StoredProfile.algorithm_version`, `PolicyRecord.length`, `PolicyRecord.categories`, `PolicyRecord.minimums`, `PolicyRecord.excluded`).
- [x] T038 [US2] Add canonical duplicate-warning and profile-limit tests to `tests/integration/test_vault_profile_persistence.py`, including case, surrounding whitespace, display-text preservation, and the 10,000-profile atomic refusal; cite `data-model.md` (`StoredProfile.service`, `StoredProfile.account`, `VaultContent.profiles`).

## Phase 5: User Story 3 — Create and verify an encrypted backup (P3)

**Goal**: Create an encrypted backup that re-reads and validates, verify it without changing
the live vault, and refuse unsafe or over-budget backups.

**Independent Test**: Create a backup from a populated vault, verify it with the correct
two secrets, and confirm the reported source vault and generation match. Attempt
verification with a wrong passphrase and a wrong keyfile and confirm both fail without
modifying the live vault.

- [x] T039 [P] [US3] Write `tests/integration/test_backup_create_verify.py` and `tests/unit/test_backup_service.py` covering backup creation, counter increment and persistence, the `generation` increment and `updated_at` update caused by counter persistence, `0600`/`0700` permissions, re-read validation, correct/wrong secrets, tampered files, no live-vault or marker change on verification, refusal from an invalid vault, the counter bound, and unit-level counter/source-metadata/restore-arithmetic cases.
- [x] T040 [US3] Implement `create_backup` in `src/masterkey/backup/service.py`: unlock and validate, increment and persist `backup_counter` (refuse at `2^32`), incrementing `generation` by exactly one and updating `updated_at` as required for every content write, serialize and validate content, derive `K_backup`, generate `backup_id` and `created_unix`, encrypt with a fresh nonce, write atomically, re-read/decrypt/validate, and report non-secret metadata; cite `data-model.md` (`VaultContent.backup_counter`, `VaultContent.generation`, `VaultContent.updated_at`, `BackupEnvelope.backup_id`, `BackupEnvelope.created_unix`, `BackupEnvelope.source`, `BackupInfo.backup_id`, `BackupInfo.path`, `BackupInfo.created_unix`, `BackupInfo.source_vault_id`, `BackupInfo.source_generation`).
- [x] T041 [US3] Implement `verify_backup` in `src/masterkey/backup/service.py`: decrypt and validate without applying, confirm content `vault_id`/`generation` equal the envelope `source`, report source vault, generation, creation time, and a non-secret summary, and never modify the live vault or marker; cite `data-model.md` (`BackupSource.vault_id`, `BackupSource.generation`, `VaultContent.vault_id`, `VaultContent.generation`, `BackupInfo.backup_id`, `BackupInfo.path`, `BackupInfo.created_unix`, `BackupInfo.source_vault_id`, `BackupInfo.source_generation`).
- [x] T042 [P] [US3] Write `tests/unit/test_keyfile_export.py` for exact 144-byte copying, `0600` mode, structure and integrity verification, optional passphrase verification, never being included in a backup, and no keyfile values in errors or logs.
- [x] T043 [US3] Implement `src/masterkey/backup/keyfile_export.py` with `export_keyfile` and `verify_keyfile_backup`, copying exact bytes, verifying structure and integrity before success, and never logging the keyfile.
- [x] T044 [US3] Add backup-counter persistence and bound-refusal coverage to `tests/integration/test_backup_create_verify.py`, asserting that persisting the counter advances `generation` by exactly one and advances `updated_at`, and including a failed backup that leaves a valid vault and any previous backup intact; cite `data-model.md` (`VaultContent.backup_counter`, `VaultContent.generation`, `VaultContent.updated_at`, `BackupEnvelope.source`).

## Phase 6: User Story 4 — Restore a vault from an encrypted backup (P4)

**Goal**: Restore vault content with explicit confirmation, preserve the current vault,
advance the generation beyond both current and source, and fail closed on keyfile mismatch.

**Independent Test**: Populate a vault, back it up, change the live vault, restore the
backup, and confirm the content matches, the generation advanced, and the pre-restore copy
exists. Repeat with a backup from a different keyfile and confirm the restore fails closed.

- [x] T045 [P] [US4] Write `tests/integration/test_backup_restore.py` covering explicit confirmation, pre-restore copy, preserved `vault_id`, generation bump, timestamp update, counter maximum, metadata mismatch, wrong keyfile, overflow refusal, and post-restore generation.
- [x] T046 [US4] Implement `restore_backup` in `src/masterkey/backup/service.py`: require both secrets, decrypt and validate, fail closed on keyfile mismatch, require confirmation, preserve `vault.mkvault.pre-restore`, keep the current `vault_id`, set `generation = max(current, source) + 1` (refuse at `2^32`), set `updated_at` to now unless that would move it backward (then refuse the restore), keep `backup_counter = max(current, backup)`, write atomically, re-read and validate; cite `data-model.md` (`VaultContent.vault_id`, `VaultContent.generation`, `VaultContent.backup_counter`, `VaultContent.updated_at`, `VaultPaths.pre_restore_path`).
- [x] T047 [US4] Implement the pre-restore copy and restore-boundary checks in `src/masterkey/vault/storage.py` and `src/masterkey/backup/service.py`, including refusal when the generation bump would reach `2^32` and a fixed failure message that reveals no content; cite `data-model.md` (`VaultPaths.pre_restore_path`, `VaultContent.generation`, `VaultContent.backup_counter`).
- [x] T048 [US4] Implement marker update after restore and add tests for equal, greater, and boundary generations; cite `data-model.md` (`RollbackMarker.vault_id`, `RollbackMarker.generation`, `RollbackMarker.updated_unix`).
- [x] T049 [P] [US4] Write `tests/integration/test_vault_fault_injection.py` restore cases for interruption between the pre-restore copy and the new write, between the prior-copy rename and the new-vault rename, and after the new-vault rename; assert the previous vault or pre-restore copy is recoverable and no empty vault is started.
- [x] T050 [US4] Implement restore recovery in `src/masterkey/vault/service.py`: offer the previous vault or pre-restore copy after an interrupted restore, never silently start empty, and never merge profiles; cite `data-model.md` (`VaultPaths.pre_restore_path`, `VaultContent.profiles`).

## Phase 7: User Story 5 — Survive interrupted writes, stale copies, and version changes (P5)

**Goal**: Recover from interrupted writes, warn on stale copies, refuse unknown versions and
downgrades, and handle algorithm-version and keyfile changes explicitly.

**Independent Test**: Simulate an interrupted write, present an older vault generation, and
present unsupported envelope and content versions. Confirm the application offers the last
valid state, warns on the older generation, and refuses unknown versions.

- [x] T051 [P] [US5] Write `tests/integration/test_vault_recovery.py` covering every atomic-write crash point, missing vault plus valid `.bak`, missing vault with no recovery, temporary-file cleanup, stale marker, missing/different marker, unknown envelope/content version, downgrade refusal, explicit migration, and failed-write preservation.
- [x] T052 [US5] Implement recovery orchestration in `src/masterkey/vault/service.py` and `src/masterkey/vault/storage.py`: offer `vault.mkvault.bak`, remove only matching temporary files, never delete the prior copy automatically, and never overwrite or delete a corrupted vault, prior copy, or backup; cite `data-model.md` (`VaultPaths.prior_copy_path`, `VaultPaths.vault_path`).
- [x] T053 [US5] Implement the stale-marker confirmation path in `src/masterkey/vault/service.py`: raise `RollbackWarning` before returning content, retry only with `rollback_confirmed=True`, abort on decline, and initialize a missing or different-identity marker only after a successful open; cite `data-model.md` (`RollbackMarker.vault_id`, `RollbackMarker.generation`).
- [x] T054 [US5] Implement explicit migration orchestration in `src/masterkey/vault/service.py` and `src/masterkey/vault/migration.py`, retaining `vault.mkvault.pre-migration-v<N>` with `0600`, never modifying the source in place, preserving identity/profile IDs/versions/history, and refusing unknown versions and downgrades; cite `data-model.md` (`VaultPaths.pre_migration_template`, `VaultEnvelope.envelope_version`, `VaultContent.content_version`, `BackupEnvelope.envelope_version`).
- [x] T055 [P] [US5] Write `tests/integration/test_vault_recovery.py` cases for algorithm-version change warning and confirmation, new profile version, changed password, keyfile replacement re-encryption, old backups unreadable without the old keyfile, and in-place KDF parameter refusal.
- [x] T056 [US5] Implement algorithm-version change and keyfile replacement/re-encryption in `src/masterkey/vault/service.py`, `src/masterkey/vault/profile_store.py`, and `src/masterkey/vault/migration.py`, updating `updated_at` for each affected content write; cite `data-model.md` (`StoredProfile.algorithm_version`, `StoredProfile.profile_version`, `StoredProfile.updated_at`, `VaultContent.updated_at`, `VaultContent.profiles`).

## Phase 8: Polish and Cross-Cutting Concerns

- [x] T057 [P] Generate `tests/vectors/v1/vault/` vectors with `tests/vectors/tools/reference_vault.py`: vault AAD, AEAD known-answer, envelope parsing, content schema, tamper, swap, atomic-write, permissions, rollback marker, and migration refusal; use synthetic fixtures only.
- [x] T058 [P] Generate `tests/vectors/v1/backup/` vectors with `tests/vectors/tools/reference_vault.py`: backup AAD, AEAD known-answer, envelope parsing, tamper, swap, create/verify/restore round trip, and wrong-secret failures; use synthetic fixtures only.
- [x] T059 [P] Create or extend `tests/vectors/v1/manifest.json` and `tests/unit/test_vault_vectors.py` to verify every vault/backup manifest SHA-256, unique `vector_id`, `approved` status, and exact reproduction of every expected AAD, ciphertext, tag, and envelope value; depends on T057 and T058.
- [x] T060 [P] Write cross-cutting secret-canary and offline tests in `tests/integration/test_vault_secret_canaries.py` and `tests/integration/test_vault_offline.py` for create, unlock, profile edit, backup, verify, restore, migration, keyfile export, and failure paths; assert zero secret occurrences and zero outbound attempts; cite `data-model.md` (`VaultContent.profiles`, `BackupEnvelope.ciphertext`, `BackupInfo.path`).
- [x] T061 [P] Write cross-cutting permission and fault-injection tests in `tests/integration/test_vault_permissions.py` and `tests/integration/test_vault_fault_injection.py` for every write, backup, restore, and migration path; assert `0600`/`0700`, lock contention, temp cleanup, usable prior state, and that a nonce-source (CSPRNG) failure or a detected duplicate nonce aborts encryption with no envelope or backup written; cite `data-model.md` (`VaultEnvelope.nonce`, `BackupEnvelope.nonce`, `VaultPaths.vault_path`, `VaultPaths.prior_copy_path`, `VaultPaths.backup_dir`, `VaultPaths.marker_path`, `VaultPaths.lock_path`, `VaultPaths.pre_restore_path`, `VaultPaths.pre_migration_template`).
- [x] T062 [P] Consolidate the final Feature 002 status in `PROJECT_PROGRESS.md`, `PROJECT_SPEC.md`, and the affected `docs/` files after T064 completes, including the explicit recovery boundary and the rollback-marker limitation; per-task execution progress is recorded in `PROJECT_PROGRESS.md` as each task completes, and this task replaces that running record with the validated final status. Depends on T064.
- [x] T063 [P] Consolidate the final threat-model traceability matrix in `docs/threat-model.md` with Feature 002 mitigations, residual risks, and explicit non-claims about compromised operating systems, same-user malware, keyloggers, screen capture, swap/core-dump inspection, secure deletion, and filesystem-level rollback; security-relevant progress is noted per task during execution, and this task records the validated final matrix. Depends on T064.
- [x] T064 Full validation suite and quickstart.md sequence: FR-026 lock-scope gap is remediated in code (exclusive advisory lock held across the full read-modify-write cycle in VaultSession mutation paths; contention returns a clear "vault is in use" error, commit `3cd9605`). **Validated 2026-12-06 in isolated `./.venv` (CPython 3.12.16 / Unicode 15.0.0): 490 tests passed; `vault/` and `backup/` reach 100% line and branch coverage; overall coverage 97.83% against the unchanged 90% gate; Ruff, mypy strict, and `pip-audit` clean. The automated quickstart equivalents (vault lifecycle, profiles/history, backup create/verify, restore, interrupted writes/recovery, permissions, secret canaries, offline) are covered by the passing suite. Feature 002 quickstart §3-8 manual checks have not been individually recorded and remain noted for the final closure evidence.**
- [x] T065 Prepare a Feature 002 release-review package in `specs/002-encrypted-vault-backup/` listing the approved spec, plan, research, data model, contracts, checklist, tasks, vectors, and validation evidence; confirm that documentation and user-facing text claim only the approved recovery paths (passphrase, original keyfile, encrypted backup, compatible version) and no unsupported recovery claim, and that loss of either secret is documented as permanent loss of access; record that independent cryptographic and source-code security review remains required before real-world use; depends on T064.

## Dependencies and Execution Order

### Phase dependencies

- **Phase 1 (Setup)**: No prerequisites.
- **Phase 2 (Foundational)**: Depends on Phase 1; blocks all user stories.
- **Phase 3 (US1)**: Depends on Phase 2; first end-to-end slice and MVP.
- **Phase 4 (US2)**: Depends on Phase 2 and US1 session orchestration.
- **Phase 5 (US3)**: Depends on Phase 2 and US1 session orchestration.
- **Phase 6 (US4)**: Depends on US3 backup create/verify.
- **Phase 7 (US5)**: Depends on Phase 2, US1 storage/service, and US4 restore.
- **Phase 8 (Polish)**: Depends on all selected user stories.

### Within Phase 2

- T008 depends on T007.
- T010 depends on T009.
- T012 depends on T011.
- T014 depends on T012.
- T016 depends on T014.
- T018 depends on T016.
- T020 depends on T014 and T016.
- T022 depends on T020.
- T024 depends on T023 and T020.
- T026 depends on T012 and T014.

### User story dependencies

- **US1**: T028 depends on T014, T020, and T022; T029 depends on T028; T030 and T031 depend on T029; T032 depends on T028.
- **US2**: T034 depends on T033 and T029; T036 depends on T035; T037 depends on T034; T038 depends on T034.
- **US3**: T040 depends on T039 and T029; T041 depends on T040; T043 depends on T042; T044 depends on T040.
- **US4**: T046 depends on T045 and T040; T047 depends on T046; T048 depends on T047; T050 depends on T049 and T046.
- **US5**: T052 depends on T051 and T020; T053 depends on T051 and T022; T054 depends on T051 and T024; T056 depends on T055 and T034.

### Polish dependencies

- T059 depends on T057 and T058.
- T060 depends on T040, T046, and T054.
- T061 depends on T020, T040, T046, and T054.
- T062 and T063 depend on T064.
- T065 depends on T064.

## Parallel Opportunities

- Setup: T004 and T005 can run in parallel after T001–T003.
- Foundational: T007, T009, T011, T013, T015, T017, T019, T021, T023, and T025 can be
  written in parallel; each implementation task then follows its test task.
- US1: T027 and T030 can run in parallel; T031 follows T029.
- US2: T033 and T035 can run in parallel; T038 follows T034.
- US3: T039 and T042 can run in parallel; T044 follows T040.
- US4: T045 and T049 can run in parallel.
- US5: T051 and T055 can run in parallel.
- Polish: T057 and T058 can run in parallel; T060 and T061 can run in parallel.

## Parallel Example: User Story 1

```text
Task: "Write tests/integration/test_vault_lifecycle.py ..."
Task: "Write tests/integration/test_vault_secret_canaries.py and test_vault_offline.py ..."
```

## Parallel Example: User Story 3

```text
Task: "Write tests/integration/test_backup_create_verify.py ..."
Task: "Write tests/unit/test_keyfile_export.py ..."
```

## Implementation Strategy

### MVP First (User Story 1 Only)

1. Complete Phase 1: Setup.
2. Complete Phase 2: Foundational (blocks all stories).
3. Complete Phase 3: User Story 1.
4. **STOP and VALIDATE**: Run the vault lifecycle, permissions, secret-canary, and offline
   tests independently.
5. Do not proceed to another story without explicit project-owner approval.

### Incremental Delivery

1. Setup + Foundational → foundation ready.
2. US1 → create/unlock MVP.
3. US2 → persistent profiles and bounded history.
4. US3 → encrypted backup and verification.
5. US4 → restore and pre-restore recovery.
6. US5 → interrupted-write recovery, stale-copy warning, and version changes.
7. Polish → vectors, cross-cutting tests, documentation, and release review.

Each story adds value without breaking the previous story. No task authorizes a commit,
push, release, or real-world credential use.

## Requirement Coverage Map

| Requirement | Tasks |
|---|---|
| FR-001 | T028, T034, T040, T046 |
| FR-002 | T014 |
| FR-003 | T014, T028 |
| FR-004 | T010 |
| FR-005 | T010, T028 |
| FR-006 | T007, T008 |
| FR-007 | T009, T010 |
| FR-008 | T028 |
| FR-009 | T011, T012, T014, T028 |
| FR-010 | T015, T016 |
| FR-011 | T015, T016 |
| FR-012 | T016, T030 |
| FR-013 | T016, T028 |
| FR-014 | T015, T016, T018 |
| FR-015 | T017, T018 |
| FR-016 | T017, T018 |
| FR-017 | T017, T018, T035 |
| FR-018 | T017, T018 |
| FR-019 | T015, T016, T035, T036 |
| FR-020 | T032, T037 |
| FR-021 | T019, T020 |
| FR-022 | T020, T028 |
| FR-023 | T020, T028 |
| FR-024 | T019, T020, T032, T051, T052 |
| FR-025 | T019, T020 |
| FR-026 | T019, T020 |
| FR-027 | T021, T022, T048 |
| FR-028 | T021, T022, T063 |
| FR-029 | T019, T020 |
| FR-030 | T020, T032, T051, T052 |
| FR-031 | T025, T026 |
| FR-032 | T010 |
| FR-033 | T007, T008 |
| FR-034 | T010, T040 |
| FR-035 | T039, T040 |
| FR-036 | T039, T040 |
| FR-037 | T039, T041 |
| FR-038 | T045, T046, T047 |
| FR-039 | T045, T046 |
| FR-040 | T042, T043 |
| FR-041 | T023, T024, T054 |
| FR-042 | T023, T024, T054 |
| FR-043 | T023, T024, T054 |
| FR-044 | T055, T056 |
| FR-045 | T062, T063, T065 |
| FR-046 | T003, T026, T041 |
| FR-047 | T003, T030, T060 |
| FR-048 | T029, T030, T060 |
| FR-049 | T030, T060 |
| FR-050 | T001, T062 |

## Success Criteria Coverage Map

| Criterion | Tasks |
|---|---|
| SC-001 | T027, T033 |
| SC-002 | T007, T027 |
| SC-003 | T031, T061, T064 |
| SC-004 | T039, T045 |
| SC-005 | T039, T045 |
| SC-006 | T031, T061, T064 |
| SC-007 | T009, T040 |
| SC-008 | T028, T046 |
| SC-009 | T017, T018 |
| SC-010 | T011, T014, T052 |
| SC-011 | T030, T060, T064 |
| SC-012 | T032, T037 |
| SC-013 | T021, T022 |
| SC-014 | T023, T024, T054 |

## Notes

- Tests are mandatory under Constitution Principle VI; do not implement a module before its
  failing tests exist.
- Vectors MUST be generated independently and reviewed before the implementation that they
  validate is accepted.
- Constrained fields are canonical in [data-model.md](data-model.md); each implementing task
  cites the exact `Entity.field` it enforces.
- `updated_at` MUST never move backward: a write whose current time is earlier than the value
  it replaces fails validation and leaves the previous artifact intact (FR-022;
  `VaultContent.updated_at`, `StoredProfile.updated_at`).
- Per-task execution progress is recorded in `PROJECT_PROGRESS.md` as each task completes;
  T062 and T063 consolidate the validated final status after T064 and are not the per-task
  tracking mechanism.
- The migration pipeline includes a clearly labelled test-only older fixture; no
  pre-release on-disk format is promised or accepted by a production reader.
- No task authorizes a Git commit, push, release, or real-world credential use. Approval
  phrases in `AGENTS.md` are required.

## Phase 3: Convergence (append-only)

The following findings emerged from the specification convergence assessment across the Phase 3 cryptographic core:

### FR-026 Lock-Scope Gap — Classification: partial / HIGH

**Specification requirement** (docs/vault-and-backup-spec.md §7.5, contracts/storage-layout.md §Advisory lock):
> "The application MUST hold an exclusive advisory lock for the duration of every read-modify-write cycle. A second instance MUST fail with a clear 'vault is in use' error rather than risk a lost update."

**Implementation reality**: The exclusive advisory lock is held only during the write operation within `atomic_write_vault()` (i.e., within the `acquire_vault_lock` context manager around `_write_vault_locked`). The full read→mutate→write cycle is not covered by the lock. Multiple public session methods mutate vault content in-memory then call `atomic_write_vault()` without holding the lock across the cycle:

- `VaultSession._persist_ordinary()` → `_write_exact()` → `atomic_write_vault()` — lock acquired only for the file-write step
- `VaultSession.add_profile()`, `update_profile()`, `remove_profile()`, `set_preferences()`, `save()`, `replace_keyfile()` — all follow this pattern where the lock does not span the in-memory read/mutation phase

**Convergence action**: No code remediation is performed during convergence (per the append-only contract). This finding is recorded for future remediation approval. The existing lock mechanism (T020, T019) provides contention protection during writes but does not satisfy FR-026's requirement of holding the exclusive lock for the duration of every read-modify-write cycle. T064 remains open; this finding contributes to that blocker.

- [x] T064 (convergence): FR-026 lock-scope gap resolved in `3cd9605` — the exclusive advisory lock is held for the full read-modify-write cycle across all `VaultSession` mutation paths (`add_profile`, `update_profile`, `remove_profile`, `set_preferences`, `save`, `replace_keyfile`), with contention returning a clear "vault is in use" error. Verified 2026-12-06; `vault/` and `backup/` are at 100% line and branch coverage.
