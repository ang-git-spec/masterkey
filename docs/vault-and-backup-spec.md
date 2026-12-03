# MasterKey Encrypted Vault, Backup, and Migration Specification

**Status**: Draft for Phase 2 review. This document specifies formats and behavior; it does
not authorize implementation.

**Version**: 0.1.1
**Created**: 2026-12-03
**Last updated**: 2026-12-03
**Owner**: MasterKey project owner
**Author**: OpenCode
**Review status**: Project-owner review completed and approved 2026-12-03; decisions V-01
to V-09 approved. Implementation still requires an approved plan and task list.

## 1. Purpose and Scope

This document specifies the encrypted local vault, encrypted backup, and migration formats
for MasterKey version 1.0. It resolves the associated-data schema that decision D-07
deferred to the vault feature plan and defines the versioning and recovery rules required by
the constitution.

It is subordinate to, in order:

1. [MasterKey Constitution](../.specify/memory/constitution.md)
2. [PROJECT_SPEC.md](../PROJECT_SPEC.md)
3. [Cryptographic architecture](cryptographic-architecture.md)
4. [Threat model](threat-model.md)
5. [Password generation and policy specification](password-generation-spec.md)

Where this document and a higher-authority document disagree, the higher-authority document
wins. Cryptographic rules in architecture Sections 5, 9, 13, 14, and 18 are restated here
for completeness, not redefined.

### 1.1 Normative language

`MUST`, `MUST NOT`, `SHOULD`, `SHOULD NOT`, and `MAY` are used as in RFC 2119.

### 1.2 Scope

In scope:

- Vault envelope format and associated data (`vault-format-v1`).
- Vault plaintext content schema (`vault-content-v1`).
- Vault persistence, atomic writes, permissions, and rollback marking.
- Backup envelope format and associated data (`backup-format-v1`).
- Backup creation, verification, and restore.
- Keyfile export and backup verification.
- Version compatibility and migration rules.

Out of scope:

- Deterministic password generation and policy encoding (see the
  [password generation specification](password-generation-spec.md)).
- Keyfile binary layout and verification tag (see architecture Sections 7 and 15).
- User-interface layout, clipboard handling, and session-lock mechanics.
- Cloud or multi-device synchronization (excluded from version 1.0).
- Recovery without the passphrase and keyfile, which does not exist.

The vault is optional for generation. Feature 001 must generate passwords with only the
passphrase, keyfile, service, account, and policy; an unavailable vault MUST NOT be treated
as an authentication failure.

## 2. Conventions

- Multi-byte integers are unsigned big-endian: `u8`, `u16be`, `u32be`, `u64be`.
- `LP(x) = u32be(len(x)) || x`, where the length counts bytes.
- Hexadecimal is lowercase and unprefixed. Base64 is standard alphabet with padding.
- JSON is UTF-8 without a byte-order mark. Duplicate keys, `NaN`, and `Infinity` are
  rejected.
- Timestamps in content are RFC 3339 UTC with seconds precision:
  `YYYY-MM-DDTHH:MM:SSZ`. Envelope and associated-data timestamps are Unix seconds.
- All cryptographic labels are ASCII byte strings with no terminator and are part of the
  format. They are never localized or edited.
- Authentication tags are compared in constant time, never with `==`.
- Plaintext vault content, decrypted profiles, and derived keys are never logged.

## 3. Threat Context and Security Objectives

The vault and backup design is driven by these threats from the
[threat model](threat-model.md):

| Threat | Relevant property |
|---|---|
| T-01 vault theft | Confidentiality and integrity under `K_vault` |
| T-02 keyfile-only theft | Vault does not reduce the cost of passphrase guessing |
| T-10 backup theft | Backups use a distinct key and contain no key material |
| T-15 rollback, replacement, deletion | Authenticated encryption does not provide freshness; best-effort marker |
| T-19 nonce reuse | Unique 96-bit nonce per encryption; bounded encryption count |
| T-24 loss of keyfile or passphrase | No recovery without both secrets |
| T-27 KDF parameter abuse | Stored parameters validated against architecture Section 8.3 |
| T-28 data remanence | No plaintext temporary files; documented deletion limits |

Security objectives:

1. The vault is unreadable and unmodifiable without both secrets.
2. Envelope metadata that affects interpretation is authenticated as associated data.
3. The authentication tag is verified before any plaintext is parsed or used.
4. Writes never destroy the last valid state on a crash.
5. Versions fail closed; migration is explicit, tested, and retains the prior artifact.
6. No generated passwords, passphrase, raw keyfile bytes, or derived keys are stored.

## 4. Key Derivation and Unlock Sequence

### 4.1 Keys

| Key | Derivation | Purpose |
|---|---|---|
| `K_vault` | HKDF-SHA-256, IKM `K_pw || K_kf`, salt `salt_ctx("MasterKey/v1/vault-encryption")`, info `MasterKey/v1/vault-encryption`, 32 bytes | Vault AEAD |
| `K_backup` | HKDF-SHA-256, IKM `K_pw || K_kf`, salt `salt_ctx("MasterKey/v1/backup-encryption")`, info `MasterKey/v1/backup-encryption`, 32 bytes | Backup AEAD |

`K_vault` and `K_backup` MUST NOT be reused for generation, verification, or each other.
They are derived per operation or per unlocked session and cleared on lock as far as Python
allows.

### 4.2 Keyfile identity

`keyfile_id = SHA-256(the exact 144 keyfile bytes)`, encoded as 64 lowercase hex characters.
It is public metadata that commits to the keyfile format, KDF parameters, salt, and key
material. It is not a secret and does not weaken the keyfile. The definition was approved
as decision V-09 on 2026-12-03.

### 4.3 Unlock order

Vault access MUST proceed in this order:

1. Read and validate the keyfile structure, versions, and parameter ranges (architecture
   Section 7.5).
2. Verify the keyfile integrity tag.
3. Validate the passphrase and verify the embedded verification tag.
4. Derive `K_vault` only after verification succeeds.
5. Parse the envelope and validate its structure and versions.
6. Confirm the envelope's `keyfile_id` and KDF fields match the loaded keyfile.
7. Reconstruct the associated data and decrypt.
8. Verify the AEAD tag before parsing plaintext.
9. Validate the content schema and the envelope/content consistency fields.
10. Check the rollback marker (Section 7.6) before presenting data.

A failure at any step fails closed. Steps 1-3 MUST produce no vault output; step 8 MUST
produce no plaintext.

## 5. Vault Envelope Format (`vault-format-v1`)

### 5.1 File layout

The vault file is a UTF-8 JSON object with the following fields and no others.

| Field | Type | Value / constraint |
|---|---|---|
| `format` | string | Exactly `"MKEYVAULT"` |
| `envelope_version` | integer | `1` |
| `cipher` | string | Exactly `"AES-256-GCM"` |
| `vault_id` | string | 32 lowercase hex characters (16 random bytes) |
| `generation` | integer | `1 <= generation < 2^32`; increments on every write |
| `keyfile_id` | string | 64 lowercase hex characters |
| `kdf` | object | `id`, `version`, `time_cost`, `memory_cost`, `parallelism` |
| `nonce` | string | 24 lowercase hex characters (12 bytes) |
| `ciphertext` | string | Base64 of the ciphertext, without the tag |
| `tag` | string | 32 lowercase hex characters (16 bytes) |

`kdf` fields and constraints:

| Field | Type | Constraint |
|---|---|---|
| `id` | integer | `1` (Argon2id) |
| `version` | integer | `19` |
| `time_cost` | integer | `3`-`10` |
| `memory_cost` | integer | `65536`-`1048576`, multiple of 1024 |
| `parallelism` | integer | `1`-`8` |

The `kdf` values MUST equal the keyfile's stored parameters. A mismatch is a format error,
not an authentication failure, because it is detectable without secrets. Out-of-range values
MUST be rejected before any key derivation beyond what the keyfile already required.

### 5.2 Associated data (approved as V-01; resolves D-07)

The associated data is a fixed-layout byte string. It is built from envelope fields, not
from the JSON text, so JSON formatting cannot affect authentication.

```
L_vault_aad = "MasterKey/v1/vault-aad"          # 22 ASCII bytes

vault_aad =
    L_vault_aad
 || u16be(envelope_version)                      # 2 bytes
 || vault_id                                     # 16 bytes
 || u64be(generation)                            # 8 bytes
 || keyfile_id                                   # 32 bytes
 || u8(kdf_id)                                   # 1 byte
 || u8(kdf_version)                              # 1 byte
 || u32be(time_cost)                             # 4 bytes
 || u32be(memory_cost)                           # 4 bytes
 || u8(parallelism)                              # 1 byte
```

Total length: 91 bytes. Every field is fixed-size, so the layout is unambiguous without
length prefixes. The AAD binds the envelope version, vault identity, generation, keyfile
identity, and KDF profile. It does not provide freshness: an attacker who restores an older
complete envelope also restores its older AAD (T-15).

The label `MasterKey/v1/vault-aad` is registered in the architecture label registry
(approved 2026-12-03). It is distinct from the `K_vault` derivation label.

### 5.3 AEAD parameters

- Cipher: AES-256-GCM from the `cryptography` library.
- Key: `K_vault`, 32 bytes.
- Nonce: exactly 12 random bytes from a cryptographically secure source, generated fresh
  for every encryption. Nonces MUST NOT be derived from counters, content, or time.
- Tag: 16 bytes. `AESGCM.encrypt` returns `ciphertext || tag`; the envelope stores the
  ciphertext and the final 16 bytes separately. Decryption MUST pass the same nonce, AAD,
  and split tag, and MUST verify before returning plaintext.
- Nonce uniqueness: the application MUST refuse to write a vault when `generation` would
  reach `2^32`, because that bounds encryptions under one key well below birthday concerns.
  The bound is unreachable in normal use; reaching it requires re-encryption under a new
  keyfile.

### 5.4 Validation order

1. Reject files larger than 24 MiB.
2. Parse strict JSON; reject duplicate keys, non-object roots, and unknown fields.
3. Validate types, string lengths, hex/base64 syntax, and decoded sizes.
4. Validate `format`, `envelope_version`, and `cipher`.
5. Validate `generation` range and `vault_id`/`keyfile_id` syntax.
6. Validate `kdf` against architecture Section 8.3 and against the loaded keyfile.
7. Reconstruct `vault_aad` and decrypt; reject any tag failure.
8. Parse and validate the plaintext content (Section 6).
9. Require content `vault_id` and `generation` to equal the envelope values.
10. Check the rollback marker.

Structural failures MAY be reported specifically. AEAD failure MUST return the generic vault
authentication error and reveal no plaintext.

### 5.5 Example envelope

Values are fictitious placeholders, not a vector.

```json
{
  "format": "MKEYVAULT",
  "envelope_version": 1,
  "cipher": "AES-256-GCM",
  "vault_id": "00112233445566778899aabbccddeeff",
  "generation": 42,
  "keyfile_id": "<64 hex characters>",
  "kdf": {
    "id": 1,
    "version": 19,
    "time_cost": 3,
    "memory_cost": 65536,
    "parallelism": 4
  },
  "nonce": "<24 hex characters>",
  "ciphertext": "<base64 ciphertext>",
  "tag": "<32 hex characters>"
}
```

## 6. Vault Plaintext Content (`vault-content-v1`)

The plaintext is a UTF-8 JSON object encrypted inside the envelope. It is never written in
plaintext to disk.

### 6.1 Top-level object

| Field | Type | Constraint |
|---|---|---|
| `content_version` | integer | `1` |
| `vault_id` | string | 32 lowercase hex; equals envelope `vault_id` |
| `generation` | integer | Equals envelope `generation` |
| `backup_counter` | integer | `0 <= backup_counter < 2^32` |
| `created_at` | string | RFC 3339 UTC, seconds precision |
| `updated_at` | string | RFC 3339 UTC, seconds precision; not before `created_at` |
| `profiles` | array | At most 10,000 profile objects |
| `preferences` | object | Section 6.4 |

### 6.2 Profile object

| Field | Type | Constraint |
|---|---|---|
| `profile_id` | string | Lowercase UUIDv4, unique within the vault |
| `service` | string | Display text, 1-256 code points, no C0/C1/NUL |
| `account` | string | Display text, 1-320 code points, no C0/C1/NUL |
| `policy` | object | Section 6.3; valid under `policy-encode-v1` |
| `algorithm_version` | integer | `1` |
| `profile_version` | integer | `>= 1`; increments on derivation-relevant change |
| `created_at` | string | RFC 3339 UTC |
| `updated_at` | string | RFC 3339 UTC; not before `created_at` |
| `history` | array | At most 50 snapshots, oldest first |

History snapshot fields:

| Field | Type | Constraint |
|---|---|---|
| `profile_version` | integer | Strictly increasing and less than the current `profile_version` |
| `service` | string | Same limits as the profile |
| `account` | string | Same limits as the profile |
| `policy` | object | Same rules as the profile |
| `algorithm_version` | integer | The version in effect for the snapshot |
| `updated_at` | string | RFC 3339 UTC |

The display `service` and `account` are stored as entered. Canonicalization is applied at
generation time. Duplicate detection SHOULD compare canonical identifiers.

### 6.3 Policy object

```json
{
  "length": 16,
  "categories": {
    "upper": true,
    "lower": true,
    "digits": true,
    "symbols": true
  },
  "minimums": {
    "upper": 1,
    "lower": 1,
    "digits": 1,
    "symbols": 1
  },
  "excluded": ["#", "@"]
}
```

`excluded` is an array of single-character strings, each exactly one Unicode scalar value,
without C0/C1/NUL, at most 256 entries. Order and duplicates are not derivation-relevant;
canonicalization deduplicates and sorts. The policy MUST satisfy every rule in the
[password generation specification](password-generation-spec.md) Section 5.3.

### 6.4 Preferences

| Field | Type | Default | Constraint |
|---|---|---|---|
| `clipboard_clear_seconds` | integer | 30 | `0`-`3600`; `0` disables automatic clearing |
| `lock_timeout_seconds` | integer | 300 | `0`-`86400`; `0` disables idle locking |
| `reveal_timeout_seconds` | integer | 15 | `0`-`3600`; `0` requires manual hide |

Preferences are not derivation inputs. Changing them does not change any password.

### 6.5 Limits

- Serialized plaintext MUST NOT exceed 16 MiB.
- Total profiles MUST NOT exceed 10,000.
- History MUST NOT exceed 50 snapshots per profile; when full, the oldest snapshot is
  dropped before appending.
- Excluded characters MUST NOT exceed 256 per policy.
- Unknown fields at any level are rejected.
- Numbers MUST be JSON integers, not floats, and within their documented ranges.

### 6.6 Prohibited content

The vault MUST NOT contain:

- the master passphrase or any representation of it;
- raw keyfile bytes or the keyfile's key material;
- `K_pw`, `K_gen`, `K_vault`, `K_backup`, `K_verify`, or `K_int`;
- generated passwords or password history;
- authentication tags from the keyfile;
- arbitrary binary blobs or executable content.

`keyfile_id` (a SHA-256 digest) is permitted. It reveals nothing about the keyfile beyond
identity.

### 6.7 Example content

Values are fictitious.

```json
{
  "content_version": 1,
  "vault_id": "00112233445566778899aabbccddeeff",
  "generation": 42,
  "backup_counter": 7,
  "created_at": "2026-12-01T09:00:00Z",
  "updated_at": "2026-12-03T10:05:00Z",
  "profiles": [
    {
      "profile_id": "6f1c2a9e-3b4d-4c8a-9e2f-1a2b3c4d5e6f",
      "service": "Example Mail",
      "account": "alice@example.invalid",
      "policy": {
        "length": 16,
        "categories": {
          "upper": true,
          "lower": true,
          "digits": true,
          "symbols": true
        },
        "minimums": {
          "upper": 1,
          "lower": 1,
          "digits": 1,
          "symbols": 1
        },
        "excluded": ["#", "@"]
      },
      "algorithm_version": 1,
      "profile_version": 3,
      "created_at": "2026-12-01T09:10:00Z",
      "updated_at": "2026-12-03T09:30:00Z",
      "history": [
        {
          "profile_version": 2,
          "service": "Example Mail",
          "account": "alice@example.invalid",
          "policy": {
            "length": 16,
            "categories": {
              "upper": true,
              "lower": true,
              "digits": true,
              "symbols": true
            },
            "minimums": {
              "upper": 1,
              "lower": 1,
              "digits": 1,
              "symbols": 1
            },
            "excluded": []
          },
          "algorithm_version": 1,
          "updated_at": "2026-12-02T14:00:00Z"
        }
      ]
    }
  ],
  "preferences": {
    "clipboard_clear_seconds": 30,
    "lock_timeout_seconds": 300,
    "reveal_timeout_seconds": 15
  }
}
```

### 6.8 Content validation

After decryption, the application MUST validate, in order:

1. Strict JSON and top-level schema.
2. `content_version` support.
3. `vault_id` and `generation` equal the envelope values.
4. Timestamps and integer ranges.
5. Unique `profile_id` values; valid UUIDv4 syntax.
6. Identifier limits and control-character rules.
7. Policy validity under `policy-encode-v1`.
8. `algorithm_version` support.
9. History version monotonicity and bounds.
10. Total size and profile-count limits.

Any failure is a content error. The application MUST NOT partially load a vault, and MUST
NOT substitute defaults for invalid fields.

## 7. Vault Operations and Persistence

### 7.1 Create

1. Verify the two secrets (Section 4.3 steps 1-3).
2. Generate a random 16-byte `vault_id`.
3. Set `generation = 1`, `backup_counter = 0`, empty profiles, default preferences.
4. Set `created_at` and `updated_at` to the current UTC time.
5. Derive `K_vault`, encrypt with a fresh nonce, build the envelope, and write atomically.
6. Re-read, decrypt, validate, and only then report success.
7. Initialize the rollback marker.

A failure at any step leaves no new vault or leaves the previous vault intact.

### 7.2 Unlock and read

Unlock follows Section 4.3. The decrypted content is held in memory only for the session
and cleared on lock as far as Python allows. The application MUST NOT write a plaintext
cache, temporary file, or log entry.

### 7.3 Mutate and write

1. Apply the mutation to an in-memory copy.
2. Increment `generation` by 1; reject if it would reach `2^32`.
3. Set `updated_at` to the current UTC time.
4. Validate the complete content (Section 6.8).
5. Serialize, encrypt with a fresh nonce, and build the envelope.
6. Write atomically (Section 7.4).
7. Re-read and validate before reporting success.
8. Update the rollback marker only after success.

A failed write MUST leave the previous vault usable and MUST NOT advance the marker.

### 7.4 Atomic write and recovery

The write sequence is normative:

1. Acquire an exclusive advisory lock on a lock file in the vault directory.
2. Create a temporary file in the same directory with mode `0600`, using an exclusive
   create and a random suffix, for example `.vault.tmp.<16 hex>`.
3. Write the complete envelope, flush, and `fsync` the temporary file.
4. If a current vault exists, rename it to `vault.mkvault.bak` (replacing any older backup),
   then `fsync` the directory.
5. Rename the temporary file to the vault path, then `fsync` the directory.
6. Release the lock.

Crash recovery:

- If the vault is missing and `vault.mkvault.bak` exists, the application MUST offer to
  restore the backup and MUST NOT silently start with an empty vault.
- Leftover `.vault.tmp.*` files MUST be removed only when they match the temporary naming
  pattern and are not the current vault.
- The `.bak` file MUST NOT be deleted automatically; it is the last valid state.
- A crash between steps 4 and 5 leaves the previous vault as `.bak` and no current vault;
  recovery restores it.

Permissions:

- Vault, backup, marker, and lock files: `0600`.
- Containing directories: `0700`.
- Existing files with broader permissions SHOULD produce a warning and an offer to fix
  them; the application MUST NOT silently change permissions on files it did not create.

### 7.5 Concurrency

The application MUST hold an exclusive advisory lock for the duration of a read-modify-write
cycle. A second instance MUST fail with a clear "vault is in use" error rather than risk a
lost update. Read-only opens MAY share a lock only if the platform supports shared locks
correctly; otherwise they use the exclusive lock.

### 7.6 Rollback marker (D-09)

The marker is a separate local file, not part of the vault:

```json
{
  "marker_version": 1,
  "vault_id": "00112233445566778899aabbccddeeff",
  "generation": 42,
  "updated_unix": 1764835200
}
```

Behavior:

- Stored with `0600` in the application state directory.
- After a successful unlock or write, update the marker to the current `vault_id` and
  `generation`.
- On open, if the marker's `vault_id` matches and the vault's `generation` is lower than the
  marker's, warn that the vault appears older than the last version used and require
  explicit confirmation before loading. Declining MUST abort the open. If the user
  confirms, the marker is updated to the loaded generation, recording the accepted state.
- If the marker is missing or has a different `vault_id`, no rollback claim is made; the
  marker is initialized after a successful open.
- The marker is not authenticated and can be rolled back or deleted by an attacker with
  filesystem access. It is best-effort only and MUST NOT be described as rollback
  protection (T-15).

### 7.7 Deletion and corruption

- A missing vault is a recoverable condition only if `.bak` or an encrypted backup exists.
- An AEAD failure is reported generically; the application MUST NOT attempt to parse the
  ciphertext or guess the cause.
- The application MUST NOT overwrite or delete a corrupted vault automatically; the user
  decides whether to restore.
- Corruption of `.bak` and backups follows the same rules.

### 7.8 Default locations (V-07)

| Artifact | Path |
|---|---|
| Vault | `$XDG_DATA_HOME/masterkey/vault.mkvault` (fallback `~/.local/share/masterkey/`) |
| Vault backup copy | `vault.mkvault.bak` in the vault directory |
| Backups | `$XDG_DATA_HOME/masterkey/backups/<backup_id>.mkbackup` |
| Rollback marker | `$XDG_STATE_HOME/masterkey/last-seen.json` (fallback `~/.local/state/masterkey/`) |
| Lock file | `vault.lock` in the vault directory |

Directories are created with `0700` and files with `0600`. The user MAY choose another
local directory; paths are never derived from the service or account identifiers.

## 8. Backup Format (`backup-format-v1`)

### 8.1 Envelope

A backup is a UTF-8 JSON object with these fields and no others.

| Field | Type | Value / constraint |
|---|---|---|
| `format` | string | Exactly `"MKEYBACKUP"` |
| `envelope_version` | integer | `1` |
| `cipher` | string | Exactly `"AES-256-GCM"` |
| `backup_id` | string | 32 lowercase hex characters (16 random bytes) |
| `created_unix` | integer | Unix seconds, `>= 0` |
| `source` | object | `vault_id` and `generation` of the snapshot |
| `keyfile_id` | string | 64 lowercase hex characters |
| `kdf` | object | Same schema and constraints as Section 5.1 |
| `nonce` | string | 24 lowercase hex characters |
| `ciphertext` | string | Base64 of the encrypted vault content |
| `tag` | string | 32 lowercase hex characters |

`source.vault_id` is 32 lowercase hex; `source.generation` is an integer in `[1, 2^32)`.

### 8.2 Associated data (approved as V-02)

```
L_backup_aad = "MasterKey/v1/backup-aad"        # 23 ASCII bytes

backup_aad =
    L_backup_aad
 || u16be(envelope_version)                      # 2 bytes
 || backup_id                                    # 16 bytes
 || u64be(created_unix)                          # 8 bytes
 || source_vault_id                              # 16 bytes
 || u64be(source_generation)                     # 8 bytes
 || keyfile_id                                   # 32 bytes
 || u8(kdf_id)                                   # 1 byte
 || u8(kdf_version)                              # 1 byte
 || u32be(time_cost)                             # 4 bytes
 || u32be(memory_cost)                           # 4 bytes
 || u8(parallelism)                              # 1 byte
```

Total length: 116 bytes. The label `MasterKey/v1/backup-aad` is registered in the
architecture label registry (approved 2026-12-03). It is distinct from the `K_backup`
derivation label.

Example envelope (values are fictitious):

```json
{
  "format": "MKEYBACKUP",
  "envelope_version": 1,
  "cipher": "AES-256-GCM",
  "backup_id": "ffeeddccbbaa99887766554433221100",
  "created_unix": 1764835200,
  "source": {
    "vault_id": "00112233445566778899aabbccddeeff",
    "generation": 42
  },
  "keyfile_id": "<64 hex characters>",
  "kdf": {
    "id": 1,
    "version": 19,
    "time_cost": 3,
    "memory_cost": 65536,
    "parallelism": 4
  },
  "nonce": "<24 hex characters>",
  "ciphertext": "<base64 ciphertext>",
  "tag": "<32 hex characters>"
}
```

### 8.3 Contents

The backup ciphertext is the exact vault content object (Section 6) serialized as UTF-8
JSON, encrypted under `K_backup` with a fresh 12-byte nonce. It contains no keyfile bytes,
no key material, no passphrase, and no generated passwords.

`created_unix` and the `source` fields are metadata; they are authenticated through the AAD
but not encrypted. They reveal the approximate backup time, source vault identity, and
source generation, which is accepted metadata leakage (T-10).

### 8.4 Create

1. Unlock the vault (Section 4.3).
2. Increment `backup_counter`; reject if it would reach `2^32`; persist the vault
   (Section 7.3). This bounds encryptions under `K_backup`.
3. Serialize and validate the current content.
4. Derive `K_backup`, generate `backup_id`, set `created_unix`, encrypt with a fresh nonce,
   and build the envelope.
5. Write atomically to the destination with `0600`; default directory `0700`.
6. Re-read, decrypt, and validate the backup before reporting success.
7. Report the backup path, time, and source generation without exposing secrets.

A backup MUST NOT be created from an invalid or unverified vault. A failed backup leaves the
vault and any previous backup intact. The counter write in step 2 is the only vault write
that is not a user content change; it exists solely to persist the encryption-count bound
across restarts.

### 8.5 Verify

Verification requires the passphrase and keyfile. The application MUST decrypt and validate
the backup content without applying it, then report the source vault, source generation,
creation time, and content summary. The backup content's `vault_id` and `generation` MUST
equal the envelope's `source.vault_id` and `source.generation`. Verification MUST NOT modify
the current vault or the marker.

### 8.6 Restore

1. Unlock or create the local vault and verify the two secrets.
2. Read, decrypt, and validate the backup.
3. Confirm the backup's keyfile binding by successful AEAD verification; a different
   keyfile fails closed.
4. Require explicit user confirmation showing the backup time and source generation.
5. Preserve the current vault as `vault.mkvault.pre-restore` with `0600`.
6. Set `generation = max(current_generation, source_generation) + 1`, keep `vault_id`
   unchanged, set `updated_at` to now, and keep `backup_counter = max(current, backup)`.
7. Write atomically, re-read, validate, and update the marker.
8. Report success and the restored generation.

Restoring does not merge profiles in version 1.0; it replaces the vault content. A merge
feature would require an approved design and new tests.

### 8.7 Keyfile export and backup verification

- Keyfile export copies the exact 144 bytes without transformation.
- Before reporting success, the application MUST parse the exported file and verify its
  integrity tag. Passphrase verification is optional at export time and required at
  restore/use time.
- Exported keyfiles are secrets: `0600`, never logged, never included in backups.
- A keyfile backup is verified structurally and with its integrity tag; verifying the
  passphrase binding requires the passphrase.

## 9. Migration and Compatibility

### 9.1 Version registry

| Identifier | Version | Meaning |
|---|---|---|
| `vault-format-v1` | 1 | Vault envelope |
| `vault-content-v1` | 1 | Vault plaintext schema |
| `backup-format-v1` | 1 | Backup envelope |
| `vault-content-v1` (in backup) | 1 | Backup plaintext schema |
| `pwdgen-v1` | 1 | Generation algorithm stored in profiles |
| `idnorm-v1` | 1 | Identifier canonicalization |
| `policy-encode-v1` | 1 | Policy encoding |
| `MKEYFILE` | 1 | Keyfile format |

Readers MUST reject unknown versions. Version 1.0 supports only the versions above.

### 9.2 Migration rules

1. Migration is explicit, user-initiated, tested, and documented.
2. The application reads and validates the old artifact, transforms it in memory, writes the
   new artifact atomically, and re-reads and validates it.
3. The pre-migration artifact MUST be retained as `vault.mkvault.pre-migration-v<N>` with
   `0600` until the user confirms success.
4. Migration MUST NOT modify the source artifact in place.
5. Migration MUST preserve `vault_id`, profile identifiers, profile versions, and history.
6. A failed migration leaves the original artifact usable.
7. Downgrade is refused with a clear message; it is never silent.
8. Historical versions and vectors remain documented so old artifacts can be understood.

### 9.3 Algorithm and keyfile changes

- Changing a profile's `algorithm_version` changes its password. It requires a warning,
  explicit confirmation, and a new `profile_version`. It does not change the vault format.
- Changing or replacing the keyfile changes `K_pw`, `K_vault`, and `K_backup`. The vault and
  backups must be re-encrypted under the new keyfile, and the old keyfile must be retained to
  read old backups.
- Keyfile KDF parameters MUST NOT be changed in place. A parameter change requires a new
  keyfile and is presented as a password-changing event.
- The application MUST warn that old backups are unreadable without the old keyfile.

### 9.4 Recovery boundaries

Recovery requires the passphrase, the original keyfile, an encrypted backup, and a
compatible version. MasterKey MUST NOT claim or imply any other recovery path. Loss of the
passphrase or keyfile is permanent loss of access. Backups do not contain either secret and
cannot substitute for them.

## 10. Error Handling

| Class | Meaning | Allowed user message |
|---|---|---|
| `VaultFormatError` | Malformed envelope, bad sizes, bad hex/base64, unknown fields, KDF mismatch | "This vault file is not valid or is not supported." |
| `VaultAuthenticationError` | AEAD tag failure | "The vault could not be opened. The passphrase, keyfile, or vault is incorrect." |
| `VaultContentError` | Decrypted content fails schema or consistency checks | "The vault contents are damaged." |
| `UnsupportedVersionError` | Unknown envelope or content version | "This vault version is not supported by this release." |
| `RollbackWarning` | Vault older than the marker | "This vault appears older than the last version used. Continue?" |
| `StorageError` | I/O failure, lock contention, permission problem | "The vault could not be saved. Check disk space and permissions." |
| `BackupFormatError` | Malformed backup envelope | "This backup file is not valid or is not supported." |
| `BackupAuthenticationError` | Backup AEAD tag failure | "The backup could not be opened. The passphrase, keyfile, or backup is incorrect." |
| `BackupContentError` | Backup content fails validation | "The backup contents are damaged." |

Rules:

- AEAD failures MUST NOT distinguish wrong passphrase, wrong keyfile, tampering, or
  corruption.
- Messages MUST NOT include plaintext, identifiers, derived keys, nonces, or offsets.
- All errors fail closed: no plaintext is returned, displayed, or written.
- Logging records error classes and counts only, never vault content or secrets.

## 11. Test Vectors and Validation

### 11.1 Vector schema

Committed vectors live under `tests/vectors/v1/` as UTF-8 JSON.

```json
{
  "vector_format_version": 1,
  "vector_id": "vault/v1/envelope-001",
  "vector_kind": "vault-envelope",
  "description": "Fixed key, nonce, AAD, and plaintext",
  "status": "draft",
  "provenance": "independent reference implementation; reviewed by <name>",
  "inputs": {
    "k_vault_hex": "<64 hex characters>",
    "vault_id": "00112233445566778899aabbccddeeff",
    "generation": 1,
    "keyfile_id": "<64 hex characters>",
    "kdf": {
      "id": 1,
      "version": 19,
      "time_cost": 3,
      "memory_cost": 65536,
      "parallelism": 4
    },
    "nonce_hex": "<24 hex characters>",
    "plaintext_hex": "<hex of the content JSON>"
  },
  "expected": {
    "aad_hex": "<hex>",
    "ciphertext_b64": "<base64>",
    "tag_hex": "<32 hex characters>",
    "envelope_json": {}
  },
  "notes": "Synthetic fixture; no real secrets."
}
```

### 11.2 Required vector categories

| Category | Validates |
|---|---|
| Vault AAD | Exact 91-byte layout for fixed inputs |
| Backup AAD | Exact 116-byte layout for fixed inputs |
| AEAD | Known-answer encryption/decryption with fixed key, nonce, AAD, plaintext |
| Envelope parsing | Field types, sizes, unknown fields, duplicate keys, version refusal |
| Content schema | Valid content, every limit, every rejection rule |
| Tamper | Single-byte changes to nonce, ciphertext, tag, and every AAD-bound field |
| Swap | Ciphertext, tag, or nonce moved between envelopes fails |
| Atomic write | Injected failures between steps 4 and 5 preserve a usable vault |
| Permissions | Created files `0600`; directories `0700` |
| Rollback marker | Equal, newer, older, missing, and different-`vault_id` cases |
| Backup | Create, verify, restore round trip; wrong keyfile and wrong passphrase fail |
| Migration | v1 fixtures, refusal of unknown versions, retained pre-migration artifact |
| Secret canary | No plaintext, passphrase, key material, or password appears in envelope, logs, or temp files |

### 11.3 Property-based tests

- Encrypt-then-decrypt round trips for arbitrary valid content.
- Any single-bit change in ciphertext, tag, or AAD-bound metadata fails authentication.
- Decryption never returns plaintext on tag failure.
- Generation always increments on write and never decreases except by restore.
- Restore always produces `generation > max(current, source)`.
- Nonces differ across encryptions under the same key in tests with a mocked RNG.
- Unknown versions never parse as v1.

### 11.4 Review

Vectors MUST be generated by an independent reference implementation, reviewed by a second
person, committed before implementation, and use only fictitious data (D-10). AEAD
known-answer tests SHOULD be cross-checked against the library's documented behavior.

## 12. Threat Model Mapping and Limitations

| Threat | Mitigation | Residual risk |
|---|---|---|
| T-01 vault theft | AES-256-GCM under `K_vault`; keyfile required | Metadata leakage (size, timestamps); offline guessing if keyfile also stolen |
| T-02 keyfile-only theft | Vault adds no oracle beyond the keyfile verification record | Verification record already permits offline guessing |
| T-10 backup theft | Distinct `K_backup`; no key material in backup | Metadata leakage; rollback; old policies in old backups |
| T-15 rollback/deletion | Atomic writes, `.bak`, best-effort marker | Not preventable against a filesystem-level attacker |
| T-19 nonce reuse | Fresh random 96-bit nonce; bounded encryption count | RNG failure or implementation defect |
| T-24 loss of secrets | Backup and restore procedures | No recovery without both secrets |
| T-27 KDF abuse | Strict parameter ranges; reject before derivation | In-range maximum cost can still delay |
| T-28 remanence | No plaintext temp files; atomic replacement | SSD, snapshots, and backups may retain data |

What this format does not provide:

- freshness or rollback protection;
- protection against a compromised operating system or same-user malware;
- protection of vault metadata such as file size and modification time;
- confidentiality of profile count or approximate content size;
- secure deletion;
- recovery without the passphrase and keyfile.

## 13. Requirements Traceability

| Requirement | Where addressed |
|---|---|
| PROJECT_SPEC 6.5 encrypted vault | Sections 4-7 |
| PROJECT_SPEC 6.6 backup and recovery | Section 8, Section 9.4 |
| PROJECT_SPEC 8 conceptual formats | Sections 5, 6, 8 |
| Constitution: authenticated encryption and unique nonce | Sections 5.2-5.3 |
| Constitution: tag before plaintext | Sections 4.3, 5.4 |
| Constitution: atomic writes and recoverable state | Section 7.4 |
| Constitution: versioned formats and fail-closed readers | Sections 5.4, 6.8, 9 |
| Constitution: backup and recovery requirements | Sections 8, 9.4 |
| Constitution: no secrets in persistent storage | Sections 6.6, 10 |
| Architecture Section 13 (vault) | Sections 4-7 |
| Architecture Section 14 (backup) | Section 8 |
| Architecture Section 18 (compatibility) | Section 9 |
| D-07 associated data | Section 5.2 (V-01) |
| D-09 rollback marker | Section 7.6 (V-06) |
| PROJECT_SPEC open items 8, 9, 10, 18 | Sections 5, 6, 8, 9; V-01 to V-04 and V-08 resolve the vault schema, profile schema, history storage, backup, and restore items |

Feature 001 does not include the vault. Its generation requirements remain satisfied
independently, as stated in Section 1.2.

## 14. Constitution Compliance Check

| Constitutional requirement | How this specification addresses it |
|---|---|
| AES-256-GCM with unique nonce | Sections 5.1-5.3; 12-byte random nonce per encryption |
| Tag verified before plaintext | Sections 4.3, 5.4, 6.8 |
| Vault contains no secrets | Sections 6.6, 8.3 |
| Atomic writes, recoverable previous state | Section 7.4 |
| Versioned formats, fail-closed readers | Sections 5.4, 6.8, 9 |
| Backup and recovery require both secrets | Sections 8.6, 9.4 |
| Rollback limitations documented | Sections 7.6, 12 |
| Restrictive permissions | Section 7.4 |
| No network capability | No network operation is defined |
| Test-first correctness (Principle VI) | Section 11 |
| Specification before implementation (Principle V) | This document plus architecture and threat model |
| Honest limitations | Section 12 |

## 15. Approved Decisions

These decisions were approved by the project owner on 2026-12-03 and are recorded in the
architecture decision registry. Label additions are recorded in the architecture label
registry. Approval does not authorize implementation; an approved plan and task list are
still required.

| ID | Decision | Status |
|---|---|---|
| V-01 | Vault AAD layout of Section 5.2, resolving D-07 | Approved 2026-12-03 |
| V-02 | Backup AAD layout of Section 8.2 | Approved 2026-12-03 |
| V-03 | Strict JSON envelope with the field encodings of Sections 5.1 and 8.1 | Approved 2026-12-03 |
| V-04 | Vault content schema of Section 6, with bounded profile history stored inside the vault (resolves open item 18) | Approved 2026-12-03 |
| V-05 | Atomic write sequence and `.bak` retention of Section 7.4 | Approved 2026-12-03 |
| V-06 | Rollback marker behavior of Section 7.6 | Approved 2026-12-03 |
| V-07 | Default storage locations under XDG data and state directories | Approved 2026-12-03 |
| V-08 | Restore semantics of Section 8.6, including the generation bump and full replacement | Approved 2026-12-03 |
| V-09 | `keyfile_id = SHA-256(exact 144 keyfile bytes)` as the public keyfile identity used in envelopes and associated data | Approved 2026-12-03 |

## 16. References

- [MasterKey Constitution](../.specify/memory/constitution.md)
- [PROJECT_SPEC.md](../PROJECT_SPEC.md)
- [Cryptographic architecture](cryptographic-architecture.md)
- [Threat model](threat-model.md)
- [Password generation and policy specification](password-generation-spec.md)
- [Feature 001 specification](../specs/001-two-secret-password-generation/spec.md)
- NIST SP 800-38D, Galois/Counter Mode (GCM) and GMAC
- RFC 5869, HKDF
- RFC 3339, Date and Time on the Internet: Timestamps
- RFC 4122, A Universally Unique IDentifier (UUID) URN Namespace
- `cryptography` documentation for `AESGCM`
- XDG Base Directory Specification

## 17. Change Control

Changes to envelope layouts, associated data, labels, key derivation, content schema, or
migration behavior require project-owner approval, a version decision, and new test vectors.
Changes that only clarify wording require review but no version bump. This document does not
authorize implementation.
