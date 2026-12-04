# Feature Specification: Encrypted Vault, Persistent Profiles, and Encrypted Backup

**Feature Branch**: `002-encrypted-vault-backup` (planned; branch not yet created)

**Created**: 2026-12-03

**Status**: Approved 2026-12-03 by the project owner for implementation.

**Input**: User description: "Encrypted vault with persistent service profiles, bounded
profile history, and encrypted backup/restore for MasterKey on Linux, using the approved
decisions V-01 through V-09 in docs/vault-and-backup-spec.md. Cover the encrypted vault
envelope, K_vault derivation, AES-256-GCM, nonce handling, AAD layout, persistent service
profiles and bounded profile history, backup envelope, K_backup, restore,
migration/version compatibility, atomic writes, 0600/0700 permissions, rollback marker,
failure paths, and explicit exclusions (no cloud, network, telemetry, or third-party
storage)."

## Clarifications

### Session 2026-12-03

No new clarifications were required. The associated-data layouts, content schema,
atomic-write sequence, rollback marker, storage locations, restore semantics, and keyfile
identity were already approved as decisions V-01 through V-09 in
`docs/vault-and-backup-spec.md`. This specification incorporates those decisions rather than
reopening them.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Create and unlock an encrypted local vault (Priority: P1)

A user who has already completed two-secret setup creates an encrypted vault on their local
machine. On later launches, the user unlocks it with the same master passphrase and keyfile
and sees the stored profile data only after both secrets are verified. If either secret is
wrong, missing, or the file has been altered, no vault content is revealed.

**Why this priority**: Without a working encrypted vault, MasterKey cannot persist
configuration or protect stored service profiles. This is the minimum viable slice of the
feature and the foundation for profile history and backup.

**Independent Test**: Create a vault with a valid passphrase and keyfile, close the
application, reopen it, and confirm the vault unlocks and returns the same content. Repeat
with a wrong passphrase, a wrong keyfile, and a single altered byte in the vault file, and
confirm that no content is returned.

**Acceptance Scenarios**:

1. **Given** a valid keyfile and master passphrase with no existing vault, **When** the user
   creates a vault, **Then** the application writes one encrypted vault artifact, re-reads
   and validates it, and reports success only after validation.
2. **Given** an existing valid vault and the correct two secrets, **When** the user unlocks
   it, **Then** the application verifies the keyfile and passphrase, verifies vault
   integrity, validates the content, and returns the stored content.
3. **Given** an existing vault, **When** the user supplies a wrong passphrase, a different
   keyfile, or a tampered vault file, **Then** the application returns one generic
   authentication failure, reveals no plaintext, and leaves the vault unchanged.
4. **Given** a vault file larger than the supported maximum, **When** the user opens it,
   **Then** the application rejects it without attempting decryption.
5. **Given** a vault with an unsupported envelope or content version, **When** the user
   opens it, **Then** the application refuses to load it and reports that the version is not
   supported by this release.
6. **Given** the two secrets are valid but no vault exists, **When** the user requests a
   password for a manually entered profile, **Then** generation still succeeds and the
   missing vault is not reported as an authentication failure.

---

### User Story 2 - Persist service profiles with bounded history (Priority: P2)

A user saves service profiles so that service, account, and password policy do not have to be
re-entered. When the user changes a derivation-relevant field, the application keeps a
bounded history of earlier profile versions so the user can review what changed, while the
history never grows without limit.

**Why this priority**: Persistent profiles are the user-visible reason to have a vault.
Bounded history preserves accountability without allowing unbounded growth.

**Independent Test**: Add several profiles, restart the application, and confirm all profiles
are present. Edit one profile repeatedly and confirm that `profile_version` increases, the
previous values appear in history, and no more than the allowed number of snapshots is kept.

**Acceptance Scenarios**:

1. **Given** an unlocked vault, **When** the user adds a service profile with valid service,
   account, and policy fields, **Then** the profile is stored with a unique identifier,
   timestamps, an algorithm version, a profile version, and an empty history.
2. **Given** an existing profile, **When** the user changes a derivation-relevant field,
   **Then** the application adds the previous state to history, increments the profile
   version, updates the timestamp, and persists the change atomically.
3. **Given** a profile whose history already holds the maximum number of snapshots, **When**
   the user makes another derivation-relevant change, **Then** the oldest snapshot is dropped
   and the new snapshot is appended, so the limit is never exceeded.
4. **Given** a change that does not affect derivation, such as a preference change, **When**
   the user saves it, **Then** no profile version or profile history entry is created.
5. **Given** more than the maximum supported number of profiles, **When** the user attempts to
   add another, **Then** the application refuses the change and leaves the vault unchanged.
6. **Given** two profiles whose service and account identifiers differ only by case or
   surrounding whitespace, **When** the user creates the second, **Then** the application
   warns about the likely duplicate using canonical identifiers.
7. **Given** an unlocked vault with profiles, **When** the user generates a password for a
   profile, **Then** generation uses the stored policy and remains deterministic and
   independent of vault availability.

---

### User Story 3 - Create and verify an encrypted backup (Priority: P3)

A user creates an encrypted backup of the vault so that a lost, corrupted, or replaced vault
can be recovered. The user can verify a backup before relying on it, and verification never
changes the live vault.

**Why this priority**: Backups are the only recovery path for vault data, and an unverified
backup is not trustworthy.

**Independent Test**: Create a backup from a populated vault, verify it with the correct two
secrets, and confirm that the reported source vault and generation match. Attempt
verification with a wrong passphrase and a wrong keyfile and confirm both fail without
modifying the live vault.

**Acceptance Scenarios**:

1. **Given** an unlocked, valid vault, **When** the user creates a backup, **Then** the
   application increments and persists the backup counter, writes one encrypted backup
   artifact, re-reads and validates it, and reports the backup location, time, and source
   generation without exposing secrets.
2. **Given** a valid backup and the correct two secrets, **When** the user verifies it,
   **Then** the application decrypts and validates the backup content, confirms it matches
   the backup metadata, and reports a content summary.
3. **Given** a backup, **When** the user verifies it with a wrong passphrase, a different
   keyfile, or a tampered file, **Then** the application reports a generic failure and does
   not modify the live vault or the rollback marker.
4. **Given** a vault that failed validation or could not be unlocked, **When** the user
   attempts a backup, **Then** the application refuses and leaves the vault and any prior
   backup intact.
5. **Given** the backup counter is one increment away from its maximum, **When** the user
   attempts another backup, **Then** the application refuses rather than reuse the bounded
   encryption budget.

---

### User Story 4 - Restore a vault from an encrypted backup (Priority: P4)

A user restores vault content from an encrypted backup after loss or corruption. The
application requires both secrets, shows what will be restored, preserves the current vault
before replacement, and never merges or silently discards data.

**Why this priority**: Restore completes the backup promise. It must be explicit and safe
because it replaces live data.

**Independent Test**: Populate a vault, back it up, change the live vault, restore the backup,
and confirm the content matches the backup, the generation advanced beyond both source and
current generations, and the pre-restore copy exists. Repeat with a backup from a different
keyfile and confirm the restore fails closed.

**Acceptance Scenarios**:

1. **Given** a valid backup and the correct two secrets, **When** the user restores it,
   **Then** the application shows the backup time and source generation and requires explicit
   confirmation before writing.
2. **Given** the user confirms a restore, **When** the application writes the restored
   content, **Then** it preserves the current vault as a restrictive pre-restore copy, keeps
   the current vault identifier, sets the generation above both current and source
   generations, and records the accepted state in the marker.
3. **Given** a backup encrypted under a different keyfile, **When** the user attempts to
   restore it, **Then** the application fails closed and leaves the current vault unchanged.
4. **Given** a restore is interrupted, **When** the user reopens the application, **Then**
   the previous vault or the pre-restore copy is recoverable and the application does not
   silently start with empty content.
5. **Given** a backup whose content metadata does not match its envelope metadata, **When**
   the user attempts to restore it, **Then** the application rejects it as damaged.
6. **Given** a successful restore, **When** the user generates a password for a restored
   profile, **Then** the password matches what the restored profile and policy produce.

---

### User Story 5 - Survive interrupted writes, stale copies, and version changes (Priority: P5)

A user is protected from common local failure modes: an interrupted write, an older vault
copy placed back on disk, or a file produced by a different format version. The application
recovers what it can, warns where it must, and refuses unknown or downgrade migrations.

**Why this priority**: These protections make the difference between a recoverable incident
and permanent data loss. They are lower priority than the primary flows but mandatory for a
trustworthy vault.

**Independent Test**: Simulate an interrupted write, present an older vault generation, and
present unsupported envelope and content versions. Confirm the application offers the last
valid state, warns on the older generation, and refuses unknown versions.

**Acceptance Scenarios**:

1. **Given** a crash that leaves a prior vault copy and no current vault, **When** the user
   opens the application, **Then** the application offers to restore the prior copy and does
   not silently create an empty vault.
2. **Given** a vault generation lower than the last accepted generation for the same vault
   identifier, **When** the user opens it, **Then** the application warns and requires
   explicit confirmation; declining aborts the open.
3. **Given** a vault with a different or missing marker, **When** the user opens it, **Then**
   the application makes no rollback claim and initializes the marker only after a successful
   open.
4. **Given** a supported older artifact, **When** the user explicitly migrates it, **Then**
   the application transforms it in memory, writes and re-validates the new artifact, and
   retains the pre-migration artifact until the user confirms success.
5. **Given** an artifact from a newer or unknown version, **When** the user attempts to open
   or migrate it, **Then** the application refuses and never treats it as a version it
   supports.
6. **Given** a request to downgrade an artifact, **When** the user attempts it, **Then** the
   application refuses with a clear message and does not modify the artifact.
7. **Given** a write failure at any point, **When** the user reopens the vault, **Then** the
   previous valid vault remains usable and the marker was not advanced past it.

---

### Edge Cases

- Vault file missing while a prior vault copy exists: the application offers recovery and
  never starts empty without telling the user.
- Vault file missing with no prior copy and no backup: the application reports that the vault
  is unavailable but does not treat generation as an authentication failure.
- Vault larger than 24 MiB, content larger than 16 MiB, or an envelope with trailing data:
  rejected before decryption.
- JSON with duplicate keys, `NaN`, `Infinity`, floats where integers are required, or unknown
  fields at any level: rejected.
- Envelope keyfile identity or KDF parameters that do not match the loaded keyfile: reported
  as a format error without revealing secrets.
- Envelope generation would reach the upper bound: write refused rather than reusing the
  encryption budget.
- Nonce source failure or a duplicate nonce: encryption aborted; no envelope written.
- Crash between moving the current vault aside and installing the new one: recovery offers
  the prior copy.
- Leftover temporary files: removed only when they match the documented temporary naming
  pattern and are not the current vault; the last valid copy is never removed automatically.
- A second application instance attempts a read-modify-write: refused with a clear "vault is
  in use" error rather than risking a lost update.
- Existing vault, marker, backup, or directory permissions are broader than required: warn
  and offer a fix; do not silently change files the application did not create.
- Vault content with an empty profile list, a profile with an empty history, or a policy
  without excluded characters: valid.
- A profile at 10,000 entries or a history at 50 snapshots: accepted until the next addition,
  which is then refused or causes the oldest snapshot to be dropped as specified.
- A policy with 256 excluded characters: accepted; 257 rejected.
- Duplicate profile identifiers, non-v4 identifiers, out-of-range timestamps, or
  `updated_at` earlier than `created_at`: content rejected as damaged.
- A backup whose `source` metadata differs from the decrypted content: rejected as damaged.
- Restoring a backup whose generation is lower than the current generation: accepted, with
  the new generation set above both.
- Changing a profile's algorithm version: requires warning, confirmation, a new profile
  version, and changes the generated password.
- Replacing the keyfile: vault and backups must be re-encrypted; old backups remain
  unreadable without the old keyfile, and the application states this.
- Keyfile KDF parameters changed in place: refused; a new keyfile is required.
- System clock moves backward during a write: the write fails validation because
  `updated_at` would be earlier than the value it replaces, and the previous vault is left
  intact rather than persisting an inconsistent timestamp order.
- Power loss, filesystem corruption, SSD remanence, and same-user malware: documented
  limitations, not solvable by this feature.

## Requirements *(mandatory)*

### Functional Requirements

#### Vault envelope, keys, and authentication

- **FR-001**: The system MUST require a verified master passphrase and keyfile before it
  creates, unlocks, reads, mutates, backs up, or restores a vault.
- **FR-002**: A vault file MUST be a strict UTF-8 JSON object containing exactly these
  fields with these meanings: `format` (`"MKEYVAULT"`), `envelope_version` (`1`), `cipher`
  (`"AES-256-GCM"`), `vault_id` (32 lowercase hex characters, generated from 16 random
  bytes), `generation` (integer in `[1, 2^32)`), `keyfile_id` (64 lowercase hex characters,
  the SHA-256 digest of the exact 144 keyfile bytes), `kdf` (object), `nonce` (24 lowercase
  hex characters), `ciphertext` (base64 without the tag), and `tag` (32 lowercase hex
  characters, 16 bytes). Missing, extra, duplicate, mistyped, or out-of-range fields MUST be
  rejected.
- **FR-003**: The `kdf` object MUST contain exactly `id` (`1`), `version` (`19`),
  `time_cost` (`3`–`10`), `memory_cost` (`65536`–`1048576`, a multiple of `1024`), and
  `parallelism` (`1`–`8`), and those values MUST equal the loaded keyfile's stored
  parameters. A mismatch MUST be reported as a format error, not as an authentication
  failure.
- **FR-004**: The vault encryption key MUST be derived with HKDF-SHA-256 using the
  concatenation of the passphrase-derived key and keyfile-derived key as input keying
  material, the context salt for `MasterKey/v1/vault-encryption`, and the same
  `MasterKey/v1/vault-encryption` label as info, producing 32 bytes. This key MUST NOT be
  reused for generation, keyfile verification, or backups.
- **FR-005**: Every vault encryption MUST use a fresh 12-byte nonce from a cryptographically
  secure random source. Nonces MUST NOT be counters, derived from content, or reused. The
  system MUST refuse to write when `generation` would reach `2^32`.
- **FR-006**: The vault associated data MUST be exactly 91 bytes: the 22-byte ASCII label
  `MasterKey/v1/vault-aad`, a 2-byte big-endian envelope version, the 16-byte vault
  identifier, an 8-byte big-endian generation, the 32-byte keyfile identity, a 1-byte KDF
  identifier, a 1-byte KDF version, a 4-byte big-endian time cost, a 4-byte big-endian memory
  cost, and a 1-byte parallelism value. It MUST be built from field values, not from JSON
  text.
- **FR-007**: The system MUST verify the authentication tag before parsing any plaintext.
  Tag comparisons MUST be performed in constant time. On tag failure it MUST return one
  generic vault authentication error, reveal no plaintext, and write nothing.
- **FR-008**: Unlock MUST proceed in this order: validate keyfile structure and ranges;
  verify keyfile integrity; verify the passphrase; derive the vault key; validate envelope
  structure and versions; confirm the envelope keyfile identity and KDF fields match the
  keyfile; reconstruct associated data; decrypt and verify the tag; validate content; check
  the rollback marker. Any failure MUST stop the sequence.
- **FR-009**: The system MUST reject a vault file larger than 24 MiB and MUST reject strict
  JSON violations, including duplicate keys, non-object roots, and unknown fields at any
  level.
- **FR-010**: The vault plaintext MUST conform to the approved content schema: content
  version `1`; matching vault identifier and generation; a backup counter in
  `[0, 2^32)`; creation and update timestamps in UTC seconds precision with update not
  before creation; at most 10,000 profiles; and the approved preferences object.
- **FR-011**: The serialized plaintext MUST NOT exceed 16 MiB. Profile policies MUST NOT
  exceed 256 excluded characters. Numbers MUST be JSON integers within their documented
  ranges.
- **FR-012**: The vault MUST NOT contain the master passphrase or any representation of it,
  raw keyfile bytes or key material, any derived key, generated passwords or password
  history, keyfile authentication tags, arbitrary binary blobs, or executable content. The
  keyfile identity digest is permitted.
- **FR-013**: The system MUST NOT partially load a vault and MUST NOT substitute defaults
  for invalid fields. Any content failure MUST leave no content available to the user, and a
  failed mutation MUST NOT persist a partial change.

#### Persistent profiles and bounded history

- **FR-014**: Each profile MUST contain a unique lowercase UUIDv4 identifier; service
  display text of 1–256 code points (whose `idnorm-v1` canonical form is the profile's
  canonical domain) and account display text of 1–320 code points, neither containing C0,
  C1, or NUL characters; a valid policy (whose enabled category sets minus exclusions are
  the profile's allowed characters); an algorithm version of `1`; a profile version of at
  least `1`; RFC 3339 UTC creation and update timestamps; and a history array of at most 50
  snapshots ordered oldest first. Each snapshot MUST contain the prior profile version,
  service, account, policy, algorithm version, and update timestamp. Removing a profile MUST
  remove it and its history; version 1.0 does not retain deleted profiles in vault history.
- **FR-015**: A derivation-relevant profile change MUST increment the profile version,
  append the prior state as a history snapshot, and update the timestamp. Snapshot versions
  MUST be strictly increasing and lower than the current profile version.
- **FR-016**: When history is full, the oldest snapshot MUST be dropped before the new one is
  appended. History MUST never exceed 50 snapshots per profile.
- **FR-017**: A change that does not affect derivation, including a preference change, MUST
  NOT increment any profile version or create a history snapshot.
- **FR-018**: Duplicate detection SHOULD compare canonical service and account identifiers,
  while the vault MUST store the display text as entered.
- **FR-019**: The system MUST support the approved preferences with their defaults and
  ranges: clipboard clear seconds (default 30, `0`–`3600`), lock timeout seconds (default
  300, `0`–`86400`), and reveal timeout seconds (default 15, `0`–`3600`). Preferences MUST
  NOT affect derivation.
- **FR-020**: Password generation for a stored profile MUST use that profile's policy and
  algorithm version and MUST remain deterministic. Manual-entry generation MUST remain
  available when no vault exists or the vault is unavailable, and an unavailable vault MUST
  NOT be reported as an authentication failure. Stored-profile generation requires an
  unlocked session; once unlocked, it MUST continue to work from in-memory content even if
  the vault file later disappears, but a locked session with no vault cannot generate from a
  stored profile.

#### Persistence, atomicity, and local storage

- **FR-021**: A write MUST follow this sequence: acquire an exclusive advisory lock in the
  vault directory; create a temporary file in the same directory with mode `0600` using
  exclusive creation and a random suffix; write the complete envelope, flush, and sync the
  file; if a current vault exists, rename it to `vault.mkvault.bak` (replacing any older
  prior copy) and sync the directory; rename the temporary file to the vault path and sync
  the directory; release the lock.
- **FR-022**: Every successful content write other than restore MUST increment `generation`
  by exactly one and update the content timestamp without moving `updated_at` backward.
  Restore sets `generation` as specified by FR-038. The system MUST reject a write that
  would reach `2^32`. A failed write MUST leave the previous vault usable and MUST NOT
  advance the marker.
- **FR-023**: After a write, the system MUST re-read, decrypt, and validate the artifact
  before reporting success.
- **FR-024**: If the vault is missing and a prior valid copy (`vault.mkvault.bak`) exists,
  the system MUST offer to restore it and MUST NOT silently start with an empty vault. It
  MUST NOT delete the prior copy automatically. Leftover temporary files MUST be removed only
  when they match the documented temporary naming pattern and are not the current vault. This
  is the missing-vault recovery path; FR-030 covers corrupted artifacts.
- **FR-025**: Vault, backup, marker, and lock files MUST be created with mode `0600`.
  Containing directories MUST be created with mode `0700`. Broader permissions on existing
  files SHOULD produce a warning and an offer to fix them; the system MUST NOT silently
  change permissions on files it did not create.
- **FR-026**: The system MUST hold an exclusive advisory lock for the duration of every
  read-modify-write cycle. A second instance MUST fail with a clear "vault is in use" error
  rather than risk a lost update.
- **FR-027**: The system MUST maintain a separate rollback marker containing a marker
  version, vault identifier, generation, and update time. After a successful unlock or
  write it MUST record the current vault identifier and generation. If the marker matches
  the vault identifier and the vault generation is lower, the system MUST warn and require
  explicit confirmation before loading; declining MUST abort the open. A missing or
  different-identifier marker MUST make no rollback claim and MUST be initialized only after
  a successful open.
- **FR-028**: The rollback marker MUST be described only as a best-effort warning. It MUST
  NOT be described or relied on as rollback protection, because a local attacker can alter
  or delete it.
- **FR-029**: Default locations MUST be local: the vault under the user's data directory at
  `masterkey/vault.mkvault`, backups under `masterkey/backups/<backup_id>.mkbackup`, the
  marker under the user's state directory at `masterkey/last-seen.json`, the prior vault copy
  as `vault.mkvault.bak` next to the vault, and the lock file as `vault.lock` in the vault
  directory, following the XDG base directory conventions with the documented fallbacks.
  Paths MUST NOT be derived from service or account identifiers.
- **FR-030**: A corrupted vault, prior copy, or backup MUST NOT be overwritten or deleted
  automatically; the user decides whether to restore. When the vault is missing, recovery is
  possible only from a prior copy (FR-024) or an encrypted backup; with neither, the vault is
  unavailable but generation from a manually entered profile remains available (FR-020).

#### Backup

- **FR-031**: A backup file MUST be a strict UTF-8 JSON object containing exactly these
  fields: `format` (`"MKEYBACKUP"`), `envelope_version` (`1`), `cipher`
  (`"AES-256-GCM"`), `backup_id` (32 lowercase hex characters, generated from 16 random
  bytes), `created_unix` (Unix seconds, non-negative), `source` (object with `vault_id` and
  `generation`), `keyfile_id` (64 lowercase hex characters), `kdf` (same schema and ranges
  as the vault), `nonce` (24 lowercase hex characters), `ciphertext` (base64), and `tag`
  (32 lowercase hex characters). Missing, extra, duplicate, mistyped, or out-of-range fields
  MUST be rejected.
- **FR-032**: The backup encryption key MUST be derived with HKDF-SHA-256 from the same
  two-secret input keying material but with the context salt and info label
  `MasterKey/v1/backup-encryption`, producing 32 bytes. It MUST be distinct from the vault
  key and from every generation key.
- **FR-033**: The backup associated data MUST be exactly 116 bytes: the 23-byte ASCII label
  `MasterKey/v1/backup-aad`, a 2-byte big-endian envelope version, the 16-byte backup
  identifier, an 8-byte big-endian creation time, the 16-byte source vault identifier, an
  8-byte big-endian source generation, the 32-byte keyfile identity, a 1-byte KDF identifier,
  a 1-byte KDF version, a 4-byte big-endian time cost, a 4-byte big-endian memory cost, and a
  1-byte parallelism value. It MUST be built from field values, not from JSON text.
- **FR-034**: The backup ciphertext MUST be the exact vault content object encrypted under
  the backup key with a fresh 12-byte nonce. A backup MUST NOT contain keyfile bytes, key
  material, the passphrase, or generated passwords.
- **FR-035**: Backup creation MUST unlock and validate the vault, increment and persist the
  backup counter, refuse when the counter would reach `2^32`, serialize and validate the
  content, derive the backup key, encrypt with a fresh nonce, write atomically with `0600`
  into a `0700` directory, and re-read, decrypt, and validate the backup before reporting
  success.
- **FR-036**: A backup MUST NOT be created from a vault that is invalid or could not be
  unlocked. A failed backup MUST leave the vault and any previous backup intact.
- **FR-037**: Verification MUST decrypt and validate the backup without applying it and
  without modifying the live vault or the marker. It MUST confirm that the decrypted
  content's vault identifier and generation equal the envelope's `source` values.
- **FR-038**: Restore MUST require both secrets, decrypt and validate the backup, fail closed
  on a keyfile mismatch, and require explicit confirmation showing the backup time and
  source generation. On confirmation it MUST preserve the current vault as
  `vault.mkvault.pre-restore` with mode `0600`, keep the current vault identifier, set the
  generation to one more than the greater of current and source generations, set the content
  update timestamp to now unless that would move it backward (in which case the restore is
  refused), keep the backup counter at the greater of the two values, write atomically,
  re-read and validate, and update the marker.
- **FR-039**: Restore MUST replace vault content in version 1.0 and MUST NOT merge profiles.
  Merging would require an approved design and new tests.
- **FR-040**: Keyfile export MUST copy the exact keyfile bytes without transformation,
  verify the exported file's structure and integrity tag before reporting success, use mode
  `0600`, never log the keyfile, and never include a keyfile in a backup. Passphrase
  verification at export is optional but is required when the keyfile is later used.

#### Versions, migration, and recovery boundaries

- **FR-041**: The system MUST recognize only the approved version identifiers
  (`vault-format-v1`, `vault-content-v1`, `backup-format-v1`, backup content
  `vault-content-v1`, `pwdgen-v1`, `idnorm-v1`, `policy-encode-v1`, and keyfile format
  `1`). Unknown versions MUST be rejected, never guessed or coerced to a supported version.
- **FR-042**: Migration MUST be explicit and user-initiated. It MUST validate the old
  artifact, transform it in memory, write the new artifact atomically, re-read and validate
  it, preserve the pre-migration artifact as `vault.mkvault.pre-migration-v<N>` with mode
  `0600` until the user confirms success, avoid modifying the source in place, and preserve
  vault identity, profile identifiers, profile versions, and history.
- **FR-043**: A failed migration MUST leave the original artifact usable. Downgrade MUST be
  refused with a clear message and MUST never be silent.
- **FR-044**: Changing a profile's algorithm version MUST warn that the password will
  change, require explicit confirmation, and create a new profile version. Changing or
  replacing the keyfile MUST require re-encrypting the vault and backups under the new
  keyfile, MUST retain the old keyfile for old backups, and MUST warn that old backups are
  unreadable without it. Keyfile KDF parameters MUST NOT be changed in place.
- **FR-045**: The system MUST NOT claim or imply any recovery path other than the passphrase,
  the original keyfile, an encrypted backup, and a compatible version. Loss of the
  passphrase or keyfile MUST be documented as permanent loss of access, and backups MUST NOT
  be described as containing or replacing either secret.

#### Errors, privacy, and exclusions

- **FR-046**: The system MUST use distinct error classes for vault format, vault
  authentication, vault content, unsupported version, rollback warning, storage, backup
  format, backup authentication, and backup content failures, with the approved
  user-facing messages. Authentication failures MUST NOT distinguish wrong passphrase,
  wrong keyfile, tampering, or corruption.
- **FR-047**: Error messages and logs MUST NOT include plaintext, vault content, identifiers,
  derived keys, nonces, keyfile bytes, the passphrase, or generated passwords. Logging MAY
  record error classes and counts only. All errors MUST fail closed.
- **FR-048**: The system MUST NOT write plaintext vault content, decrypted profiles, or
  derived keys to a cache, temporary file, log, or diagnostic artifact. Session content
  MUST be cleared on lock as far as the implementation language permits, without claiming
  guaranteed memory erasure.
- **FR-049**: All vault, profile, backup, restore, migration, marker, and recovery behavior
  MUST be local. The system MUST NOT require or perform network access, cloud storage,
  telemetry, analytics, external authentication, third-party password storage, or
  multi-device synchronization.
- **FR-050**: User-interface layout, clipboard handling, and session-lock mechanics are
  outside this feature except where this specification defines preference values or
  lock-time clearing expectations.

### Key Entities *(include if data involved)*

- **Vault envelope**: The encrypted on-disk artifact. Holds format and version identifiers,
  cipher, vault identity, generation, keyfile identity, KDF profile, nonce, ciphertext, and
  authentication tag. It is the only persistent representation of vault content.
- **Vault content**: The decrypted object containing content version, vault identity,
  generation, backup counter, timestamps, profiles, and preferences. It exists only in
  memory while unlocked.
- **Service profile**: A saved combination of service display text, account display text,
  password policy, algorithm version, profile version, timestamps, and bounded history.
- **History snapshot**: A prior derivation-relevant state of a profile, retained oldest
  first and capped at 50 per profile.
- **Preferences**: User settings for clipboard clearing, idle locking, and secret reveal.
  They do not affect generated passwords.
- **Backup envelope**: An encrypted copy of vault content with its own identity, creation
  time, source vault identity and generation, keyfile identity, KDF profile, nonce,
  ciphertext, and tag.
- **Keyfile identity**: A public digest that commits to the keyfile format and contents
  without revealing key material. It binds envelopes and associated data to a keyfile.
- **Rollback marker**: A separate local record of the last accepted vault identity and
  generation. It is a best-effort warning, not authenticated protection.
- **Vault prior copy**: The last valid vault state retained during atomic replacement and
  used for crash recovery.
- **Pre-restore / pre-migration copy**: A restrictive copy of the vault retained before a
  destructive operation so the user can recover the prior state.
- **Lock file**: A local advisory lock that prevents concurrent read-modify-write cycles.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: A user can create a vault and later unlock it with the correct two secrets, and
  the stored profiles survive an application restart with zero data loss in 100% of tested
  create–close–reopen cycles.
- **SC-002**: In 100% of tested cases, a wrong passphrase, a wrong keyfile, or any
  single-byte modification to the nonce, ciphertext, tag, or associated-data-bound metadata
  causes the open to fail with no plaintext returned.
- **SC-003**: In fault-injection tests covering every step of the write sequence, 100% of
  interrupted writes leave either the previous vault or the new vault usable, with zero
  cases of an empty or unrecoverable vault.
- **SC-004**: A user can create, verify, and restore a backup with the correct two secrets,
  and the restored content matches the source exactly in 100% of tested round trips.
- **SC-005**: In 100% of tested cases, a backup created under one keyfile cannot be verified
  or restored under a different keyfile, and the live vault remains unchanged.
- **SC-006**: Every vault, backup, marker, and lock file created by the system has mode
  `0600`, and every directory it creates has mode `0700`, in 100% of permission checks.
- **SC-007**: Across all tested encryptions, 100% of nonces are unique, and no vault write
  occurs when the generation or backup counter would exceed its bound.
- **SC-008**: The vault generation increases by exactly one on every successful ordinary
  content write, and restore always produces a generation greater than both the current and
  source generations, in 100% of tested sequences.
- **SC-009**: Profile history never exceeds 50 snapshots and total profiles never exceed
  10,000; the 51st addition or 10,001st profile is handled exactly as specified with no
  partial write.
- **SC-010**: Unknown envelope or content versions, malformed JSON, oversized files, and
  out-of-range KDF parameters are rejected before decryption in 100% of negative tests.
- **SC-011**: Secret-canary tests find zero occurrences of the passphrase, keyfile bytes,
  derived keys, decrypted content, or generated passwords in written envelopes, backups,
  marker files, temporary files, logs, or error messages.
- **SC-012**: Password generation for a stored profile succeeds from an unlocked session
  even if the vault file later disappears, and produces the same result as generation from
  the equivalent manually entered profile.
- **SC-013**: A vault older than the last accepted generation triggers a confirmation prompt
  in 100% of marker tests, and declining the prompt results in no content being loaded.
- **SC-014**: In 100% of migration tests, a failed migration leaves the original artifact
  readable, and an unknown-version or downgrade request is refused without modifying any
  artifact.

## Assumptions

- The target platform is Linux, and the application may rely on XDG base-directory
  conventions and local filesystem features for atomic rename and advisory locking.
- The existing two-secret feature (Feature 001) supplies passphrase handling, keyfile
  verification, identifier canonicalization, policy encoding, and deterministic generation.
  This feature consumes those capabilities and does not redefine them.
- A profile's "canonical domain" is the `idnorm-v1` canonical form of its service display
  text, and its "allowed characters" are the enabled category sets under the v1 symbol set
  minus excluded characters. These are derived at generation time; the vault stores display
  text and policy, not duplicate derived fields.
- The vault is optional. Users may generate passwords without ever creating one, and an
  unavailable vault is not an authentication failure. Vault creation is explicit and is not
  triggered silently by password generation.
- Backup creation and restore are user-initiated. Automatic or scheduled backups and
  automatic retention or pruning of old backups are out of scope for version 1.0; backups
  accumulate in the chosen local directory.
- A single local user owns the vault and its backups. Multi-user shared vaults and
  multi-device synchronization are out of scope for version 1.0.
- Users understand that the passphrase and keyfile are both required and that losing either
  one is permanent loss of access unless an encrypted backup and both secrets still exist.
- The approved decisions V-01 through V-09 and the formats in
  `docs/vault-and-backup-spec.md` are authoritative. This specification restates their
  user-visible and security behavior; it does not reopen or alter them.
- Cryptographic algorithm and format parameters named here (HKDF-SHA-256, AES-256-GCM,
  Argon2id, SHA-256, 12-byte nonces, 16-byte tags, 91-byte and 116-byte associated data,
  and the documented size and count limits) are security requirements, not implementation
  choices. Selection of libraries, modules, and code structure belongs to the plan.
- Version 1.0 migrates only from documented earlier artifacts; no pre-release artifact
  format is promised support.
- System time is approximately correct. A write that would persist an inconsistent
  timestamp order fails validation and leaves the previous vault intact.
- Protection against a compromised operating system, same-user malware, keyloggers, screen
  capture, swap or core-dump inspection, secure-deletion guarantees, and filesystem-level
  rollback is explicitly not provided. The feature documents these limitations honestly.
- No cloud service, network connection, telemetry, analytics, external authentication, or
  third-party password storage is used or required at any point.
