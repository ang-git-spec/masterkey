# Contract: Vault Format (`vault-format-v1` and `vault-content-v1`)

**Feature**: [../spec.md](../spec.md) | **Plan**: [../plan.md](../plan.md)
**Created**: 2026-12-03
**Status**: Design contract. No implementation code is defined here.

This contract restates the approved vault envelope, associated data, content schema, and
validation order. The authoritative source is
[`docs/vault-and-backup-spec.md`](../../../docs/vault-and-backup-spec.md) Sections 4–7;
this document defines the implementation boundary.

## Vault envelope

The vault file is a strict UTF-8 JSON object with exactly these fields and no others.

```json
{
  "format": "MKEYVAULT",
  "envelope_version": 1,
  "cipher": "AES-256-GCM",
  "vault_id": "<32 lowercase hex characters>",
  "generation": 1,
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
`VaultEnvelope.*` and `KdfProfile.*`.

Rules:

- Missing, extra, duplicate, mistyped, or out-of-range fields are rejected.
- The file MUST NOT exceed 24 MiB and MUST be rejected before decryption when oversized.
- `kdf` values MUST equal the loaded keyfile's stored parameters. A mismatch is a format
  error, not an authentication failure.
- `keyfile_id` MUST equal `SHA-256(the exact 144 keyfile bytes)` encoded as 64 lowercase hex
  characters.
- The ciphertext excludes the 16-byte tag; the tag is stored separately.

## Vault associated data (91 bytes)

The associated data is a fixed-layout byte string built from typed field values, never from
JSON text.

```text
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

Total length: exactly 91 bytes. The label is part of the format and is never localized or
edited. The layout binds the envelope version, vault identity, generation, keyfile identity,
and KDF profile. It does not provide freshness; an older complete envelope also carries its
older AAD.

## AEAD parameters

- Cipher: AES-256-GCM from the `cryptography` library.
- Key: `K_vault`, exactly 32 bytes, derived with HKDF-SHA-256 from `K_pw || K_kf`, using
  salt `salt_ctx("MasterKey/v1/vault-encryption")` and info
  `MasterKey/v1/vault-encryption`.
- Nonce: exactly 12 random bytes from `secrets.token_bytes(12)` for every encryption.
  Nonces MUST NOT be counters, derived from content, or reused.
- Tag: 16 bytes. The envelope stores the ciphertext and the final 16 bytes separately.
- Decryption MUST pass the same nonce, AAD, and tag and MUST verify the tag before any
  plaintext is returned.
- The system MUST refuse to write when `generation` would reach `2^32`.

## Vault content

The decrypted plaintext is a strict UTF-8 JSON object with exactly these fields and no
others.

```json
{
  "content_version": 1,
  "vault_id": "<32 lowercase hex characters>",
  "generation": 1,
  "backup_counter": 0,
  "created_at": "2026-12-01T09:00:00Z",
  "updated_at": "2026-12-01T09:00:00Z",
  "profiles": [],
  "preferences": {
    "clipboard_clear_seconds": 30,
    "lock_timeout_seconds": 300,
    "reveal_timeout_seconds": 15
  }
}
```

The profile object is:

```json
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
```

Field constraints are canonical in [`../data-model.md`](../data-model.md) under
`VaultContent.*`, `StoredProfile.*`, `HistorySnapshot.*`, `PolicyRecord.*`, and
`Preferences.*`.

Rules:

- Serialized plaintext MUST NOT exceed 16 MiB.
- At most 10,000 profiles; at most 50 history snapshots per profile; at most 256 excluded
  characters per policy.
- Unknown fields at any level are rejected.
- Numbers MUST be JSON integers, not floats, and within their documented ranges.
- `VaultContent.vault_id` and `VaultContent.generation` MUST equal the envelope values.
- `PolicyRecord` omits `symbol_set_id` because `vault-content-v1` has exactly one approved
  symbol set; loading supplies `symbol_set_id = 1` as the schema-level implied constant.
- The vault MUST NOT contain the passphrase, raw keyfile bytes, key material, derived keys,
  generated passwords, password history, keyfile authentication tags, arbitrary binary
  blobs, or executable content.

## Validation order

1. Reject files larger than 24 MiB.
2. Parse strict JSON; reject duplicate keys, non-object roots, `NaN`, `Infinity`, floats
   where integers are required, and unknown fields.
3. Validate types, string lengths, hex/base64 syntax, and decoded sizes.
4. Validate `format`, `envelope_version`, and `cipher`.
5. Validate `generation` range and `vault_id`/`keyfile_id` syntax.
6. Validate `kdf` ranges and equality with the loaded keyfile.
7. Reconstruct `vault_aad` and decrypt; reject any tag failure with the generic vault
   authentication error and no plaintext.
8. Parse and validate the plaintext content.
9. Require content `vault_id` and `generation` to equal the envelope values.
10. Check the rollback marker before presenting data.

A failure at any step fails closed. Structural failures may be reported specifically; AEAD
failure MUST be generic and MUST NOT distinguish wrong passphrase, wrong keyfile, tampering,
or corruption.

## Unlock order

1. Validate the keyfile structure, versions, and parameter ranges.
2. Verify the keyfile integrity tag.
3. Validate the passphrase and verify the embedded verification tag.
4. Derive `K_vault` only after verification succeeds.
5. Parse the envelope and validate its structure and versions.
6. Confirm `keyfile_id` and `kdf` match the loaded keyfile.
7. Reconstruct the associated data and decrypt.
8. Verify the AEAD tag before parsing plaintext.
9. Validate the content schema and envelope/content consistency fields.
10. Check the rollback marker before presenting data.

## Write sequence

1. Acquire an exclusive advisory lock in the vault directory.
2. Create a temporary file in the same directory with mode `0600`, exclusive creation, and
   a random `.vault.tmp.<16 hex>` suffix.
3. Write the complete envelope, flush, and `fsync` the file.
4. If a current vault exists, rename it to `vault.mkvault.bak` (replacing any older prior
   copy), then `fsync` the directory.
5. Rename the temporary file to the vault path, then `fsync` the directory.
6. Release the lock.
7. Re-read, decrypt, and validate the artifact before reporting success.
8. Update the rollback marker only after success.

A failed write MUST leave the previous vault usable and MUST NOT advance the marker.
Persisting the backup counter during backup creation is a content write and follows this
same sequence: it increments `generation` by exactly one and updates `updated_at`.

## Example values

All example values are fictitious placeholders, not committed vectors. Committed vectors
live in `tests/vectors/v1/vault/` and use synthetic data only.
