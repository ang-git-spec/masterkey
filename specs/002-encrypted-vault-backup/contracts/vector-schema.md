# Contract: Vault and Backup Test-Vector Schema

**Feature**: [../spec.md](../spec.md) | **Plan**: [../plan.md](../plan.md)
**Created**: 2026-12-03
**Status**: Design contract. No implementation code is defined here.

Committed vectors prove the approved vault and backup formats independently of the
implementation. They use only synthetic fixtures and contain no real credentials, keyfiles,
vaults, or generated passwords.

## Location and manifest

- Vault vectors: `tests/vectors/v1/vault/`.
- Backup vectors: `tests/vectors/v1/backup/`.
- Reference generator: `tests/vectors/tools/reference_vault.py`.
- Manifest: `tests/vectors/v1/manifest.json` (extended with the vault and backup entries) or
  a feature-local manifest under each subdirectory with a top-level digest reference.

The reference generator MUST NOT import `src/masterkey`. Every vector has a unique
`vector_id`; the manifest records each file's SHA-256, `vector_id`, `vector_kind`, and
`status` (`approved` only after review).

## Vector schema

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

Rules:

- `status` is `draft` until a second-person review records approval; only `approved`
  vectors gate implementation.
- `provenance` names the independent reference implementation and the reviewer.
- Fixed keys, nonces, and plaintext are synthetic and clearly labeled.
- A vector never contains a real passphrase, keyfile, vault, backup, or generated password.

## Required vector categories

| Category | Validates |
|---|---|
| Vault AAD | Exact 91-byte layout for fixed inputs; every field position and width |
| Backup AAD | Exact 116-byte layout for fixed inputs; every field position and width |
| AEAD | Known-answer encryption/decryption with fixed key, nonce, AAD, and plaintext |
| Envelope parsing | Field types, sizes, unknown fields, duplicate keys, version refusal |
| Content schema | Valid content, every limit, every rejection rule |
| Tamper | Single-byte changes to nonce, ciphertext, tag, and every AAD-bound field |
| Swap | Ciphertext, tag, or nonce moved between envelopes fails |
| Atomic write | Injected failures between steps 4 and 5 preserve a usable vault |
| Permissions | Created files `0600`; directories `0700` |
| Rollback marker | Equal, newer, older, missing, and different-`vault_id` cases |
| Backup | Create, verify, restore round trip; wrong keyfile and wrong passphrase fail |
| Migration | V1 fixtures, refusal of unknown versions, retained pre-migration artifact |
| Secret canary | No plaintext, passphrase, key material, or password appears in envelope, logs, or temp files |

## Vector-to-task mapping

- Vault AAD vectors are consumed by `tests/unit/test_vault_aad.py` and the vault AAD builder.
- Backup AAD vectors are consumed by `tests/unit/test_backup_aad.py` and the backup AAD
  builder.
- AEAD and envelope vectors are consumed by `tests/unit/test_vault_crypto.py` and
  `tests/unit/test_vault_envelope.py`.
- Content and limit vectors are consumed by `tests/unit/test_vault_content.py`.
- Tamper, swap, and negative vectors are consumed by the unit and integration suites.
- Backup vectors are consumed by `tests/unit/test_backup_envelope.py` and
  `tests/unit/test_backup_service.py`.
- Permission, fault-injection, marker, migration, and secret-canary vectors are consumed by
  the corresponding integration suites.

## Review and change control

- Vectors are generated independently, reviewed by a second person, and committed before
  the implementation that they validate is accepted.
- AEAD known-answer tests SHOULD be cross-checked against the library's documented behavior.
- Changing a label, AAD layout, envelope field, content field, or limit requires a new
  format version, a decision record, and new vectors. The existing vectors are never edited
  in place to match a changed implementation.
