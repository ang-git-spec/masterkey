# Contract: Backup Format (`backup-format-v1`)

**Feature**: [../spec.md](../spec.md) | **Plan**: [../plan.md](../plan.md)
**Created**: 2026-12-03
**Status**: Design contract. No implementation code is defined here.

This contract restates the approved backup envelope, associated data, creation, verification,
and restore behavior. The authoritative source is
[`docs/vault-and-backup-spec.md`](../../../docs/vault-and-backup-spec.md) Section 8; this
document defines the implementation boundary.

## Backup envelope

The backup file is a strict UTF-8 JSON object with exactly these fields and no others.

```json
{
  "format": "MKEYBACKUP",
  "envelope_version": 1,
  "cipher": "AES-256-GCM",
  "backup_id": "<32 lowercase hex characters>",
  "created_unix": 1764835200,
  "source": {
    "vault_id": "<32 lowercase hex characters>",
    "generation": 42
  },
  "keyfile_id": "<64 lowercase hex characters>",
  "kdf": {
    "id": 1,
    "version": 19,
    "time_cost": 3,
    "memory_cost": 65536,
    "parallelism": 4
  },
  "nonce": "<24 lowercase hex characters>",
  "ciphertext": "<standard base64 without the tag>",
  "tag": "<32 lowercase hex characters>"
}
```

Field constraints are canonical in [`../data-model.md`](../data-model.md) under
`BackupEnvelope.*`, `BackupSource.*`, and `KdfProfile.*`.

Rules:

- Missing, extra, duplicate, mistyped, or out-of-range fields are rejected.
- `source.vault_id` is 32 lowercase hex characters; `source.generation` is an integer in
  `[1, 2^32)`.
- `keyfile_id` MUST equal the loaded keyfile identity; `kdf` MUST equal the loaded keyfile
  parameters.
- The ciphertext is the exact vault content object encrypted under `K_backup` with a fresh
  12-byte nonce. It contains no keyfile bytes, key material, passphrase, or generated
  passwords.
- `created_unix` and `source` are authenticated metadata but are not encrypted. They reveal
  the approximate backup time, source vault identity, and source generation, which is
  accepted metadata leakage.

## Backup associated data (116 bytes)

The associated data is a fixed-layout byte string built from typed field values, never from
JSON text.

```text
L_backup_aad = "MasterKey/v1/backup-aad"         # 23 ASCII bytes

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

Total length: exactly 116 bytes. The label is part of the format and is never localized or
edited. It is distinct from the `K_backup` derivation label.

## AEAD parameters

- Cipher: AES-256-GCM from the `cryptography` library.
- Key: `K_backup`, exactly 32 bytes, derived with HKDF-SHA-256 from `K_pw || K_kf`, using
  salt `salt_ctx("MasterKey/v1/backup-encryption")` and info
  `MasterKey/v1/backup-encryption`.
- Nonce: exactly 12 random bytes from `secrets.token_bytes(12)` for every encryption.
- Tag: 16 bytes. The envelope stores the ciphertext and the final 16 bytes separately.
- Decryption MUST pass the same nonce, AAD, and tag and MUST verify the tag before any
  plaintext is returned.
- `K_backup` MUST be distinct from `K_vault` and from every Feature 001 generation key.

## Creation

1. Unlock and validate the vault through the approved vault unlock order.
2. Increment `backup_counter`; refuse if it would reach `2^32`; persist the vault with the
   approved write sequence. Persisting the counter is a content write: it increments
   `generation` by exactly one and updates `updated_at` before the backup envelope records
   `source.generation`. The counter is not a user content change, but it still bounds
   encryptions under `K_backup` across restarts.
3. Serialize and validate the current content.
4. Derive `K_backup`, generate a 16-byte `backup_id`, set `created_unix`, encrypt with a
   fresh nonce, and build the envelope.
5. Write atomically to the destination with `0600`; default directory `0700`.
6. Re-read, decrypt, and validate the backup before reporting success.
7. Report the backup path, time, and source generation without exposing secrets.

A backup MUST NOT be created from a vault that is invalid or could not be unlocked. A failed
backup leaves a valid vault and any previous backup intact, even if the counter has advanced.

## Verification

Verification requires the passphrase and keyfile. It MUST:

1. Parse and validate the envelope.
2. Confirm `keyfile_id` and `kdf` match the loaded keyfile.
3. Reconstruct the 116-byte AAD and decrypt; fail with the generic backup authentication
   error on any tag failure.
4. Validate the decrypted content.
5. Confirm that the content `vault_id` and `generation` equal the envelope `source` values.
6. Report the source vault, source generation, creation time, and a non-secret content
   summary.

Verification MUST NOT modify the live vault or the rollback marker. It MUST NOT apply the
backup content.

## Restore

1. Unlock or create the local vault and verify the two secrets.
2. Read, decrypt, and validate the backup.
3. Confirm the backup's keyfile binding by successful AEAD verification; a different
   keyfile fails closed.
4. Require explicit user confirmation showing the backup time and source generation.
5. Preserve the current vault as `vault.mkvault.pre-restore` with mode `0600`.
6. Set `generation = max(current_generation, source_generation) + 1`; refuse if this would
   reach `2^32`. Keep the current `vault_id`, set `updated_at` to now unless that would move
   it backward (in which case the restore is refused), and keep
   `backup_counter = max(current, backup)`.
7. Write atomically, re-read, validate, and update the marker.
8. Report success and the restored generation.

Restore replaces vault content in version 1.0 and MUST NOT merge profiles. A merge would
require an approved design and new tests. A failed or interrupted restore MUST leave the
previous vault or the pre-restore copy recoverable and MUST NOT silently start with empty
content.

## Keyfile export and backup verification

- Keyfile export copies the exact 144 bytes without transformation.
- Before reporting success, export parses the exported file and verifies its integrity tag.
- Passphrase verification is optional at export and required when the keyfile is later
  used.
- Exported keyfiles are secrets: mode `0600`, never logged, never included in a backup.
- A keyfile backup is verified structurally and with its integrity tag; verifying the
  passphrase binding requires the passphrase.

## Error behavior

- `BackupFormatError`: malformed envelope, bad sizes, bad hex/base64, unknown fields, KDF
  mismatch. Message: "This backup file is not valid or is not supported."
- `BackupAuthenticationError`: AEAD tag failure. Message: "The backup could not be opened.
  The passphrase, keyfile, or backup is incorrect."
- `BackupContentError`: decrypted content fails schema or consistency checks. Message:
  "The backup contents are damaged."
- `UnsupportedVersionError`: unknown envelope or content version. Message: "This backup
  version is not supported by this release."
- `StorageError`: I/O failure, lock contention, or permission problem. Message: "The backup
  could not be saved. Check disk space and permissions."

Errors MUST NOT include plaintext, identifiers, derived keys, nonces, keyfile bytes, offsets,
or generated passwords. All errors fail closed.

## Example values

All example values are fictitious placeholders, not committed vectors. Committed vectors
live in `tests/vectors/v1/backup/` and use synthetic data only.
