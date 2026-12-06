# Contract: Vault and Backup API

**Feature**: [../spec.md](../spec.md) | **Plan**: [../plan.md](../plan.md)
**Created**: 2026-12-03
**Status**: Design contract. No implementation code is defined here.

This contract defines the public Python surface of the Feature 002 vault and backup
services. The future desktop application, tests, and independent tools consume this
interface. Implementations MUST satisfy it and MUST NOT add a network, GUI, or
database dependency.

## Package boundary

```text
masterkey/
├── vault/
│   ├── aad.py            # build_vault_aad, build_backup_aad
│   ├── content.py        # VaultContent, StoredProfile, HistorySnapshot, PolicyRecord, Preferences
│   ├── crypto.py         # K_vault/K_backup derivation and AES-256-GCM helpers
│   ├── envelope.py       # VaultEnvelope parse/serialize/validate
│   ├── json_strict.py    # strict JSON parsing and serialization
│   ├── marker.py         # RollbackMarker read/write/compare
│   ├── migration.py      # version registry, explicit migration, downgrade refusal
│   ├── profile_store.py  # profile CRUD, bounded history, duplicate detection
│   ├── service.py        # VaultSession create/unlock/mutate/write
│   └── storage.py        # VaultPaths, permissions, lock, atomic write, recovery
└── backup/
    ├── envelope.py       # BackupEnvelope parse/serialize/validate
    ├── keyfile_export.py # exact-byte keyfile export and verification
    └── service.py        # create_backup, verify_backup, restore_backup
```

The package MUST NOT import PySide6, `requests`, `urllib`, `socket`, or any network,
GUI, or database module. Importing the vault or backup package MUST NOT read the user's
home directory, create files, or start threads.

## Value types

```python
@dataclass(frozen=True)
class VaultPaths:
    vault_path: Path
    prior_copy_path: Path
    backup_dir: Path
    marker_path: Path
    lock_path: Path
    pre_restore_path: Path
    pre_migration_template: str

    @classmethod
    def from_environment(
        cls,
        *,
        data_home: Path | None = None,
        state_home: Path | None = None,
    ) -> "VaultPaths": ...


@dataclass(frozen=True)
class PolicyRecord:
    length: int
    categories: Mapping[str, bool]
    minimums: Mapping[str, int]
    excluded: tuple[str, ...]


@dataclass(frozen=True)
class Preferences:
    clipboard_clear_seconds: int = 30
    lock_timeout_seconds: int = 300
    reveal_timeout_seconds: int = 15


@dataclass(frozen=True)
class HistorySnapshot:
    profile_version: int
    service: str
    account: str
    policy: PolicyRecord
    algorithm_version: int
    updated_at: str


@dataclass(frozen=True)
class StoredProfile:
    profile_id: str
    service: str
    account: str
    policy: PolicyRecord
    algorithm_version: int
    profile_version: int
    created_at: str
    updated_at: str
    history: tuple[HistorySnapshot, ...]


@dataclass(frozen=True)
class VaultContent:
    content_version: int
    vault_id: str
    generation: int
    backup_counter: int
    created_at: str
    updated_at: str
    profiles: tuple[StoredProfile, ...]
    preferences: Preferences


@dataclass(frozen=True)
class BackupInfo:
    backup_id: str
    path: Path
    created_unix: int
    source_vault_id: str
    source_generation: int
```

All field constraints are canonical in [`../data-model.md`](../data-model.md). Constructors
validate and fail closed; they never clamp, repair, or substitute defaults for present
invalid values.

## Vault session

```python
class VaultSession:
    @classmethod
    def create(
        cls,
        paths: VaultPaths,
        keyfile: Keyfile,
        passphrase: Passphrase,
        *,
        now: datetime | None = None,
    ) -> "VaultSession": ...

    @classmethod
    def unlock(
        cls,
        paths: VaultPaths,
        keyfile: Keyfile,
        passphrase: Passphrase,
        *,
        rollback_confirmed: bool = False,
        now: datetime | None = None,
    ) -> "VaultSession": ...

    @property
    def content(self) -> VaultContent: ...

    @property
    def paths(self) -> VaultPaths: ...

    def add_profile(
        self,
        service: str,
        account: str,
        policy: PasswordPolicy,
        *,
        now: datetime | None = None,
    ) -> StoredProfile: ...

    def update_profile(
        self,
        profile_id: str,
        *,
        service: str | None = None,
        account: str | None = None,
        policy: PasswordPolicy | None = None,
        algorithm_version: int | None = None,
        confirmed: bool = False,
        now: datetime | None = None,
    ) -> StoredProfile: ...

    def remove_profile(self, profile_id: str) -> None: ...

    def set_preferences(
        self,
        preferences: Preferences,
        *,
        now: datetime | None = None,
    ) -> None: ...

    def generate(self, profile_id: str) -> GeneratedPassword: ...

    def save(self, *, now: datetime | None = None) -> VaultContent: ...

    def lock(self) -> None: ...
```

Rules:

- `create` verifies both secrets, writes a new vault atomically, re-reads and validates it,
  initializes the marker, and returns a session only after validation succeeds.
- `unlock` follows the approved unlock order and returns a session only after the
  authentication tag, content, and marker checks succeed. A stale-generation marker raises
  `RollbackWarning` unless `rollback_confirmed=True`; declining aborts the open.
- Mutating methods apply the change in memory, persist it atomically by incrementing
  `generation` by exactly one, update `updated_at`, re-read and validate, and update the
  marker. They return only after the persisted artifact validates.
- `generate` maps the stored profile to a Feature 001 `ServiceProfile` and calls
  `generate_password`. It does not require the vault file to be present after unlock and
  never treats an unavailable vault as an authentication failure.
- `lock()` clears the in-memory content, key, and passphrase references on a best-effort
  basis and does not claim guaranteed memory erasure.
- A session holds the keyfile and passphrase only for its lifetime. It never writes them to
  disk, logs, or exception messages.
- A second session that attempts a read-modify-write while the lock is held fails with a
  fixed "vault is in use" storage error.

## Backup functions

```python
def create_backup(
    session: VaultSession,
    *,
    now: datetime | None = None,
) -> BackupInfo: ...


def verify_backup(
    backup_path: Path,
    keyfile: Keyfile,
    passphrase: Passphrase,
) -> BackupInfo: ...


def restore_backup(
    session: VaultSession,
    backup_path: Path,
    *,
    confirmed: bool = False,
    now: datetime | None = None,
) -> VaultContent: ...
```

Rules:

- `create_backup` unlocks and validates the vault through the session, increments and
  persists `backup_counter` (refusing at `2^32`); because persisting the counter is a
  content write, it also increments `generation` by exactly one and updates `updated_at`
  before the backup envelope records `source.generation`. It then serializes and validates
  the content, writes the backup atomically with `0600` into a `0700` directory, and
  re-reads, decrypts, and validates it before returning. A failed backup leaves a valid
  vault and any previous backup intact.
- `verify_backup` decrypts and validates without applying, without modifying the live vault
  or marker, and confirms the content `vault_id` and `generation` equal the envelope
  `source` values.
- `restore_backup` requires both secrets, decrypts and validates the backup, fails closed on
  a keyfile mismatch, and requires `confirmed=True` after the caller shows the backup time
  and source generation. On success it preserves `vault.mkvault.pre-restore`, keeps the
  current `vault_id`, sets `generation = max(current, source) + 1` (refusing at `2^32`),
  sets `updated_at` to now unless that would move it backward (in which case the restore is
  refused), keeps `backup_counter = max(current, backup)`, writes atomically, re-reads and
  validates, and updates the marker. It replaces content and never merges profiles.

## Keyfile export

```python
def export_keyfile(
    keyfile: Keyfile,
    destination: Path,
    *,
    passphrase: Passphrase | None = None,
) -> None: ...


def verify_keyfile_backup(
    path: Path,
    *,
    passphrase: Passphrase | None = None,
) -> VerificationResult: ...
```

Rules:

- `export_keyfile` copies the exact 144 keyfile bytes without transformation, writes with
  `0600`, parses the exported file, and verifies its integrity tag before reporting
  success. Passphrase verification is optional at export.
- `verify_keyfile_backup` validates structure and integrity; it additionally verifies the
  passphrase binding when a passphrase is supplied.
- A keyfile is never included in a backup and is never logged.

## Migration

```python
@dataclass(frozen=True)
class MigrationPlan:
    artifact_kind: Literal["vault", "backup"]
    from_version: int
    to_version: int
    requires_confirmation: bool


def plan_migration(
    artifact_path: Path,
    *,
    artifact_kind: Literal["vault", "backup"],
) -> MigrationPlan: ...


def migrate_vault(
    paths: VaultPaths,
    keyfile: Keyfile,
    passphrase: Passphrase,
    *,
    confirmed: bool = False,
    now: datetime | None = None,
) -> VaultContent: ...
```

Rules:

- `plan_migration` recognizes only the approved version identifiers and rejects unknown
  versions. Downgrade is refused with a clear message.
- `migrate_vault` is explicit and user-initiated. It validates the old artifact, transforms
  it in memory, writes and re-validates the new artifact, retains the pre-migration copy as
  `vault.mkvault.pre-migration-v<N>` with `0600` until the user confirms success, never
  modifies the source in place, and preserves vault identity, profile identifiers, profile
  versions, and history.
- A failed migration leaves the original artifact usable.

## Result and error types

```python
class RollbackWarning(MasterKeyError): ...


class VaultFormatError(MasterKeyError): ...


class VaultAuthenticationError(MasterKeyError): ...


class VaultContentError(MasterKeyError): ...


class BackupFormatError(MasterKeyError): ...


class BackupAuthenticationError(MasterKeyError): ...


class BackupContentError(MasterKeyError): ...
```

Reused from Feature 001: `UnsupportedVersionError`, `StorageError`, `AuthenticationError`,
`KeyfileFormatError`, `KeyfileIntegrityError`, `IdentifierError`, `PolicyError`, and
`ConfirmationRequiredError`.

Rules:

- `VaultAuthenticationError` and `BackupAuthenticationError` use the fixed generic
  messages from [../spec.md](../spec.md) FR-046 and the vault specification Section 10.
  They never distinguish wrong passphrase, wrong keyfile, tampering, or corruption.
- Exceptions never contain plaintext, identifiers, derived keys, nonces, keyfile bytes,
  offsets, or generated passwords.
- Every error path fails closed: no content is returned, displayed, or written.

## Invariants

1. Both secrets are required for create, unlock, mutate, backup, verify, restore, migration,
   and keyfile export verification.
2. Verification is independent of the vault; an unavailable vault is not an authentication
   failure.
3. Identical content and format version produce the same decrypted content and the same
   generated passwords.
4. A changed secret, identifier, policy byte, or algorithm version changes the generated
   output, except with negligible probability.
5. No function writes plaintext vault content, decrypted profiles, derived keys, or
   generated passwords to a cache, temporary file, log, or diagnostic artifact.
6. No function makes a network call.
7. Tag verification happens inside `AESGCM` before plaintext is returned; no code parses
   plaintext before authentication.
8. Unsupported versions raise `UnsupportedVersionError`; they never fall back.
9. The public package does not expose a function that derives a password from raw key
   material; the only generation entry point remains Feature 001 `generate_password`.
10. Every ordinary write increments `generation` by exactly one; restore sets
    `generation = max(current, source) + 1`. The marker is updated only after a successful
    re-read and validation.

## Threading

The vault and backup services are synchronous. Feature 001 Argon2id verification may block
for approximately 0.5–1.0 seconds. The future GUI MUST call these services from a worker
thread and MUST NOT block its event loop. The services do not create threads and do not
import Qt.
