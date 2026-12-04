# Research: Encrypted Vault, Persistent Profiles, and Encrypted Backup

**Feature**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)
**Created**: 2026-12-03
**Status**: Resolved; no `NEEDS CLARIFICATION` items remain.

This document records the technical decisions needed to execute the plan. Cryptographic
rules, envelope layouts, associated-data layouts, storage locations, and restore semantics
are taken from the approved
[vault, backup, and migration specification](../../docs/vault-and-backup-spec.md),
[cryptographic architecture](../../docs/cryptographic-architecture.md), and
[threat model](../../docs/threat-model.md). They are not reopened here.

## R-01 — Runtime and reuse of Feature 001

- **Decision**: Keep CPython 3.12.x with Unicode 15.0.0 as the only supported runtime. The
  vault consumes Feature 001 `Passphrase`, `Keyfile`, `load_keyfile`, `verify_keyfile`,
  `canonicalize_service`, `canonicalize_account`, `PasswordPolicy`, `validate_policy`,
  `encode_policy`, `ServiceProfile`, and `generate_password`. Add one internal
  two-secret authentication helper that returns `K_pw` only after keyfile integrity and
  passphrase verification succeed; it is not exported from the top-level package.
- **Rationale**: Reusing the approved core keeps one implementation of the two-secret
  model, one verification path, one canonicalization version, and one generation
  algorithm. A second implementation would risk divergence and unapproved behavior.
- **Alternatives considered**:
  - Reimplementing keyfile verification inside the vault: rejected as duplication and a
    second authentication oracle.
  - Allowing a vault to be opened with a vault-specific secret: rejected because it
    violates the two-secret model and the approved recovery boundary.

## R-02 — AES-256-GCM and key derivation

- **Decision**: Use `cryptography.hazmat.primitives.ciphers.aead.AESGCM` with a 32-byte key,
  a fresh 12-byte nonce from `secrets.token_bytes(12)`, and a 16-byte tag. Derive `K_vault`
  and `K_backup` with the existing HKDF-SHA-256 helper, using IKM `K_pw || keyfile.key_material`
  and the labels `MasterKey/v1/vault-encryption` and `MasterKey/v1/backup-encryption`
  respectively. The same labels are used as the `info` input and in `salt_ctx`.
- **Rationale**: This is the approved construction. `AESGCM.encrypt` returns
  `ciphertext || tag`; the envelope stores the ciphertext and the final 16 bytes separately.
  `AESGCM.decrypt` verifies the tag before returning plaintext, so no separate manual tag
  comparison is required or permitted. Distinct labels keep `K_vault`, `K_backup`, and
  Feature 001 subkeys independent.
- **Alternatives considered**:
  - A single key for vault and backup: rejected by the domain-separation requirement.
  - Manual GCM composition or a custom AEAD: prohibited by the constitution.
  - Nonce counters: rejected because the approved nonce is random and the encryption-count
    bound is enforced through `generation` and `backup_counter`.

## R-03 — Strict JSON parsing and serialization

- **Decision**: Implement a shared strict JSON layer for vault and backup envelopes and for
  decrypted content. Reject duplicate keys with an `object_pairs_hook`, reject `NaN` and
  `Infinity` with `parse_constant`, reject floats and booleans where integers are required,
  reject unknown fields using explicit allowlists, and validate hex/base64 syntax before
  decoding. Serialize with UTF-8, no BOM, compact separators, and no `NaN`/`Infinity`.
- **Rationale**: FR-002, FR-009, FR-031, and the vault specification require strict,
  fail-closed JSON. The associated data is built from typed field values, so JSON
  formatting never affects authentication.
- **Alternatives considered**:
  - Default `json.loads`: rejected because it accepts duplicate keys and non-finite
    constants and coerces numbers loosely.
  - Schema libraries: rejected as unnecessary dependencies for a small fixed schema.
  - Hashing JSON text into the AAD: rejected by V-01, V-02, and V-03.

## R-04 — Associated-data construction

- **Decision**: Build the 91-byte vault AAD and the 116-byte backup AAD with explicit
  `struct.pack(">H", ...)`, `struct.pack(">I", ...)`, `struct.pack(">Q", ...)`, and fixed
  byte slices. Assert the final lengths and every field width. Labels are module constants
  of exactly 22 and 23 ASCII bytes.
- **Rationale**: Fixed-width fields make the layout unambiguous and independent of JSON
  text. A length assertion catches accidental layout drift before encryption.
- **Alternatives considered**:
  - Length-prefixed fields: rejected because the approved layouts are fixed-width.
  - Building the AAD from serialized JSON: prohibited because formatting could change the
    authentication result.

## R-05 — Default storage locations and permissions

- **Decision**: Resolve paths from `XDG_DATA_HOME` and `XDG_STATE_HOME`, with fallbacks
  `~/.local/share` and `~/.local/state`. Vault at
  `<data>/masterkey/vault.mkvault`; backups at
  `<data>/masterkey/backups/<backup_id>.mkbackup`; marker at
  `<state>/masterkey/last-seen.json`; prior copy at `vault.mkvault.bak` beside the vault;
  lock at `vault.lock` beside the vault; pre-restore at `vault.mkvault.pre-restore`;
  pre-migration at `vault.mkvault.pre-migration-v<N>`. Create directories with `0700` and
  files with `0600`. Never derive a path from a service or account identifier.
- **Rationale**: V-07 fixes the locations. A separate state directory keeps the marker out
  of the vault directory while preserving a local-only design. Identifier-derived paths
  would leak profile information and create traversal risk.
- **Alternatives considered**:
  - Storing everything beside the vault: rejected because the approved marker location is
    the state directory.
  - Using the current working directory: rejected as non-deterministic and unsafe.
  - Sanitizing service names into filenames: rejected because paths must not be derived
    from identifiers.

## R-06 — Advisory locking, atomic writes, and recovery

- **Decision**: Use Linux `fcntl.flock` on `vault.lock` with `LOCK_EX | LOCK_NB` for the
  duration of every read-modify-write cycle; a contention failure raises a storage error
  whose fixed message says the vault is in use. Create the temporary file in the vault
  directory with `O_CREAT | O_EXCL`, mode `0600`, and a random `.vault.tmp.<16 hex>` name;
  write the complete envelope, flush, `fsync` the file, rename the current vault to
  `vault.mkvault.bak` (replacing any older prior copy), `fsync` the directory, rename the
  temporary file to the vault path, and `fsync` the directory again. Remove only
  `.vault.tmp.*` files that match the documented pattern and are not the current vault.
  Never delete `.bak` automatically.
- **Rationale**: This is the V-05 sequence and satisfies the constitution's atomic
  persistence requirement. A non-blocking exclusive lock gives a clear "vault is in use"
  error instead of risking a lost update. Keeping the temporary file in the same directory
  makes the final rename atomic on a POSIX filesystem.
- **Alternatives considered**:
  - Writing in place: rejected because a crash could destroy the only valid vault.
  - Writing to `/tmp`: rejected because cross-filesystem renames are not atomic and
    plaintext-adjacent temporary files could leak.
  - Blocking indefinitely on the lock: rejected because a second instance should fail
    closed with an actionable message.

## R-07 — Rollback marker semantics

- **Decision**: Store the marker as strict JSON with `marker_version` (`1`), `vault_id`,
  `generation`, and `updated_unix`. After a successful unlock or write, update it to the
  current vault identity and generation. On open, if the marker's `vault_id` matches and
  the vault generation is lower, raise a fixed `RollbackWarning` before returning content;
  the caller may retry with `rollback_confirmed=True`. Declining aborts the open. A missing
  or different-identifier marker makes no claim and is initialized only after a successful
  open. The marker is best-effort only and is never described as rollback protection.
- **Rationale**: This is the V-06 behavior. The marker is unauthenticated and can be
  altered or deleted by anyone with filesystem access, so the implementation must not
  overstate it. The warning message must not include identifiers, nonces, or offsets.
- **Alternatives considered**:
  - Treating the marker as authenticated: rejected because it is not protected by a key.
  - Refusing an older vault unconditionally: rejected because the specification requires a
    warning and explicit confirmation, not an irreversible block.

## R-08 — Profile model, history, and policy mapping

- **Decision**: Define a persisted `StoredProfile` that wraps the Feature 001 derivation
  fields plus `profile_id`, `created_at`, `updated_at`, and `history`. A
  derivation-relevant change increments `profile_version` by exactly one, appends the prior
  state as a `HistorySnapshot`, updates `updated_at`, and drops the oldest snapshot when
  history already holds 50. A preference-only change does not increment any profile
  version or create a snapshot. Removing a profile removes its history; version 1.0 keeps
  no tombstones. Duplicate detection compares `canonicalize_service` and
  `canonicalize_account` output but stores display text as entered.
- **Policy mapping**: The vault policy object stores `length`, `categories`, `minimums`, and
  `excluded`. It does not serialize `symbol_set_id` because `vault-content-v1` has exactly
  one approved symbol set; the loader supplies `symbol_set_id = 1` as the schema-level
  implied constant, not as a substituted default for an invalid field. All other invalid
  fields fail closed.
- **Rationale**: This matches V-04 and FR-014 through FR-020. Keeping history inside the
  authenticated content avoids a second encrypted artifact. Canonical duplicate detection
  is a warning, not a hard uniqueness rule, because two profiles may intentionally target
  the same canonical identifier with different display text.
- **Alternatives considered**:
  - Storing history in a separate file: rejected by V-04 and the bounded-history decision.
  - Retaining deleted profiles as tombstones: rejected because version 1.0 does not retain
    deleted profiles in vault history.
  - Treating canonical duplicates as hard errors: rejected because the specification says
    to warn about likely duplicates.

## R-09 — Backup creation, verification, and restore

- **Decision**: Create a backup by unlocking and validating the vault, incrementing and
  persisting `backup_counter` (refusing at `2^32`); because persisting the counter is a
  content write, it also increments `generation` by exactly one and updates `updated_at`.
  Then serialize and validate the current content, derive `K_backup`, generate a 16-byte
  `backup_id` and `created_unix`,
  encrypting the exact content object with a fresh nonce, writing atomically with `0600`
  into a `0700` directory, and re-reading, decrypting, and validating the backup before
  reporting success. Verification decrypts and validates without applying, without
  modifying the live vault or marker, and requires the content `vault_id` and `generation`
  to equal the envelope `source` values. Restore requires explicit confirmation, preserves
  the current vault as `vault.mkvault.pre-restore` with `0600`, keeps the current
  `vault_id`, sets `generation = max(current, source) + 1` (refusing if that would reach
  `2^32`), sets `updated_at` to now unless that would move it backward (in which case the
  restore is refused), keeps `backup_counter = max(current, backup)`, writes
  atomically, re-reads and validates, and updates the marker. Restore replaces content and
  never merges profiles.
- **Rationale**: This is V-08 and FR-031 through FR-039. Persisting the counter before
  encryption bounds the number of encryptions under `K_backup` across restarts. The
  counter persistence is not a user content change, but it is still a content write under
  FR-022: `generation` increases by exactly one and `updated_at` advances before the
  backup envelope records `source.generation`. A failed backup leaves a valid vault and any
  previous backup intact, even if the counter has advanced.
- **Alternatives considered**:
  - Incrementing the counter only after a successful backup: rejected because a crash
    could reuse the same bounded encryption budget.
  - Merging on restore: rejected because version 1.0 replaces content and a merge requires
    a new approved design and tests.
  - Overwriting the current vault without a pre-restore copy: rejected because restore must
    preserve a recoverable prior state.

## R-10 — Migration and version compatibility

- **Decision**: Implement an explicit version registry for `vault-format-v1`,
  `vault-content-v1`, `backup-format-v1`, backup content `vault-content-v1`, `pwdgen-v1`,
  `idnorm-v1`, `policy-encode-v1`, and keyfile format `1`. Readers reject unknown versions
  and never coerce them. Migration is explicit and user-initiated, validates the old
  artifact, transforms it in memory, writes and re-validates the new artifact, retains the
  pre-migration artifact as `vault.mkvault.pre-migration-v<N>` with `0600` until the user
  confirms success, never modifies the source in place, and preserves vault identity,
  profile identifiers, profile versions, and history. A failed migration leaves the
  original usable; downgrade is refused with a clear message.
- **Release scope**: Version 1.0 has no released older vault envelope. The migration
  pipeline is implemented and exercised with a clearly labelled test-only synthetic older
  fixture; that fixture is not a supported on-disk format and is never accepted by a
  production reader. Keyfile replacement is handled as a re-encryption event under R-11,
  not as a silent migration.
- **Rationale**: FR-041 through FR-043 require explicit, fail-closed version handling and
  retention of the pre-migration artifact. Implementing the pipeline now avoids a future
  format change becoming an ad-hoc code path. The test-only fixture keeps the promise that
  no pre-release artifact format is supported.
- **Alternatives considered**:
  - Accepting a newer version by ignoring unknown fields: rejected because unknown fields
    must be rejected.
  - In-place migration: rejected because a failure could destroy the only readable copy.
  - Silent downgrade: rejected because downgrade must be refused.

## R-11 — Algorithm-version and keyfile changes

- **Decision**: Changing a profile's `algorithm_version` warns that the generated password
  will change, requires explicit confirmation, and creates a new profile version. Changing
  or replacing the keyfile requires re-encrypting the vault and backups under the new
  keyfile, retaining the old keyfile for old backups, and warning that old backups are
  unreadable without it. Keyfile KDF parameters MUST NOT be changed in place; a parameter
  change requires a new keyfile and is presented as a password-changing event.
- **Rationale**: FR-044 and the vault specification Section 9.3. The two-secret model and
  deterministic generation both depend on version and keyfile identity being explicit.
- **Alternatives considered**:
  - Mutating KDF parameters in the existing keyfile: rejected because it changes the
    keyfile identity and all derived keys without a new format or explicit event.
  - Re-encrypting old backups automatically: rejected because the old keyfile may no longer
    be available and the user must be told the consequence.

## R-12 — Error taxonomy and secret redaction

- **Decision**: Add `VaultFormatError`, `VaultAuthenticationError`, `VaultContentError`,
  `RollbackWarning`, `BackupFormatError`, `BackupAuthenticationError`, and
  `BackupContentError` to the existing typed error hierarchy. Reuse
  `UnsupportedVersionError` and `StorageError`. Each class has a stable code and the fixed
  user-facing message from the vault specification Section 10. Authentication failures are
  generic and never distinguish wrong passphrase, wrong keyfile, tampering, or corruption.
  Errors never contain plaintext, identifiers, derived keys, nonces, keyfile bytes, or
  offsets. Logging records classes and counts only.
- **Rationale**: FR-046 and FR-047 require distinct classes with non-secret messages. A
  stable taxonomy lets the future GUI map failures without parsing strings.
- **Alternatives considered**:
  - One generic vault exception: rejected because format, content, version, rollback, and
    storage failures need different handling.
  - Including field values or offsets in errors: prohibited because they can disclose
    metadata or plaintext structure.

## R-13 — Test-vector provenance and schema

- **Decision**: Generate vault and backup vectors with a standalone reference tool at
  `tests/vectors/tools/reference_vault.py` that does not import `src/masterkey`. Store
  vectors under `tests/vectors/v1/vault/` and `tests/vectors/v1/backup/`, with a
  `manifest.json` containing SHA-256 digests, unique `vector_id` values, and an `approved`
  status. Required categories: vault AAD, backup AAD, AEAD known-answer, envelope parsing,
  content schema, tamper, swap, atomic-write fault injection, permissions, rollback
  marker, backup round trip, migration refusal, and secret canary.
- **Rationale**: Constitution Principle VI and D-10 require independent vectors committed
  before implementation. A separate reference tool prevents the implementation from
  defining its own expected output. Subdirectories extend the existing `tests/vectors/v1/`
  convention without colliding with Feature 001 vector filenames.
- **Alternatives considered**:
  - Generating vectors with production code: rejected as circular.
  - Reusing Feature 001 vectors: insufficient for the vault/backup labels, AAD layouts,
    envelope schemas, and restore semantics.
  - A new top-level vector version directory: rejected because the vault formats are
    version 1 and the existing convention is `tests/vectors/v1/`.

## R-14 — Test strategy and coverage

- **Decision**: Use Pytest. Require at least 90% project line coverage and 100% branch
  coverage for `src/masterkey/vault/` and `src/masterkey/backup/`, with any justified
  exclusion documented. Use table-driven tests, seeded deterministic loops, and fault
  injection at every atomic-write and restore step rather than adding `hypothesis`.
- **Rationale**: The constitution sets the coverage gates. Fault injection is the only
  credible way to verify SC-003 and the interrupted-restore behavior. Seeded loops cover
  property-style checks without a new dependency.
- **Alternatives considered**:
  - `hypothesis`: useful but adds a dependency and nondeterministic shrinking; deferred
    until a concrete need is approved.
  - Coverage below the constitutional threshold: prohibited.

## R-15 — Dependency, CI, and documentation strategy

- **Decision**: Introduce no new runtime dependency. Extend the existing CI workflow to run
  the vault/backup unit, integration, and vector suites with the coverage gates, plus
  Ruff, mypy strict, `pip-audit`, and `detect-secrets`. Update `PROJECT_PROGRESS.md`,
  `PROJECT_SPEC.md`, and the affected `docs/` files only after the implementation and
  validation tasks are approved and completed.
- **Rationale**: The constitution requires declared, constrained, vulnerability-scanned
  dependencies, automated formatting, typing, and security checks, and synchronized
  documentation. Reusing the existing toolchain keeps the dependency surface minimal.
- **Alternatives considered**:
  - A separate vault test runner or framework: rejected as unnecessary.
  - Updating progress before validation: prohibited by the constitution.

## R-16 — GUI, threading, and scope boundary

- **Decision**: Expose a synchronous vault/backup service API. The future PySide6 GUI must
  call Argon2id, AES-256-GCM, and filesystem operations off the UI thread. The vault and
  backup modules do not import PySide6, do not create threads, and do not define UI
  layout, clipboard handling, or session-lock mechanics. Preference values are stored and
  validated; the UI that consumes them belongs to a later feature.
- **Rationale**: The constitution requires the cryptographic core to be independent of the
  GUI. Keeping the service synchronous makes it testable and lets the GUI choose its
  concurrency model.
- **Alternatives considered**:
  - Async service API: rejected as unnecessary complexity for a local single-user
    application.
  - Qt signals in the service layer: prohibited by the layering rule.

## R-17 — Keyfile export

- **Decision**: Export the exact 144 keyfile bytes without transformation, write with
  `0600`, verify the exported file's structure and integrity tag before reporting success,
  and never include a keyfile in a backup. Passphrase verification at export is optional;
  verification is required when the keyfile is later used.
- **Rationale**: FR-040. Exact-byte export preserves the keyfile identity and avoids
  re-deriving or re-encoding key material.
- **Alternatives considered**:
  - Re-serializing the keyfile from parsed fields: rejected because it could change bytes
    and break identity.
  - Including the keyfile in a backup: prohibited because backups must not contain key
    material.
