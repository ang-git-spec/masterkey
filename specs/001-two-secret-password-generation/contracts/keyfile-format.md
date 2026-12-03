# Contract: Keyfile Format (`MKEYFILE` v1)

**Feature**: [../spec.md](../spec.md) | **Plan**: [../plan.md](../plan.md)
**Created**: 2026-12-03
**Status**: Design contract. The authoritative cryptographic definition is
[cryptographic architecture Section 7](../../../docs/cryptographic-architecture.md).

## Layout

The keyfile is a fixed 144-byte binary record.

| Offset | Size | Field | Encoding | v1 value / meaning |
|---|---|---|---|---|
| 0 | 8 | `magic` | ASCII | `MKEYFILE` |
| 8 | 2 | `format_version` | u16be | `1` |
| 10 | 2 | `flags` | u16be | `0`; reserved, must be zero |
| 12 | 1 | `kdf_id` | u8 | `1` = Argon2id |
| 13 | 1 | `kdf_version` | u8 | `19` |
| 14 | 2 | `reserved` | u16be | `0` |
| 16 | 4 | `time_cost` | u32be | 3–10; default `3` |
| 20 | 4 | `memory_cost` | u32be | 65536–1048576 KiB, multiple of 1024; default `65536` |
| 24 | 1 | `parallelism` | u8 | 1–8; default `4` |
| 25 | 7 | `reserved` | bytes | `0` |
| 32 | 16 | `salt` | bytes | CSPRNG output, unique per keyfile |
| 48 | 32 | `key_material` | bytes | 256 bits of CSPRNG output |
| 80 | 32 | `verification_tag` | bytes | HMAC-SHA-256, see below |
| 112 | 32 | `integrity_tag` | bytes | HMAC-SHA-256, see below |

Total size: exactly 144 bytes. The header is bytes 0–31.

## Tag computation

Let `B` be the 144-byte record.

- `K_int = HKDF-SHA-256(ikm = K_kf, salt = salt_ctx("MasterKey/v1/keyfile-integrity"),
  info = "MasterKey/v1/keyfile-integrity", length = 32)`
- `integrity_tag = HMAC-SHA-256(K_int, "MasterKey/v1/keyfile-integrity-tag" || B[0:112])`
- `K_verify = HKDF-SHA-256(ikm = K_pw || K_kf,
  salt = salt_ctx("MasterKey/v1/keyfile-verification"),
  info = "MasterKey/v1/keyfile-verification", length = 32)`
- `verification_tag = HMAC-SHA-256(K_verify,
  "MasterKey/v1/keyfile-verification-tag" || B[0:80])`

`K_pw` is Argon2id over the NFC passphrase and the stored salt with the stored parameters.
`salt_ctx(label) = SHA-256("MasterKey/v1/hkdf-salt" || keyfile_salt || label)`.

The integrity tag detects accidental corruption only. It is not an authentication
mechanism, because an attacker who rewrites the keyfile can recompute it.

## Validation order

1. Read with a bounded read; reject sizes other than 144 bytes.
2. Check `magic`, `format_version`, `flags`, `kdf_id`, `kdf_version`, and reserved bytes.
3. Validate KDF parameters against the approved ranges.
4. Derive `K_int`; recompute and compare `integrity_tag` in constant time.
5. Validate the passphrase.
6. Derive `K_pw` and `K_verify`; recompute and compare `verification_tag` in constant time.
7. Use `K_kf` only after all checks pass.

Structural and integrity failures may be specific. A verification-tag mismatch MUST return
the single generic authentication failure.

## Creation and persistence

1. Generate 16-byte salt and 32-byte key material with `secrets.token_bytes`.
2. Select KDF parameters within the approved ranges.
3. Derive `K_int`, `K_pw`, and `K_verify`.
4. Build the 144-byte record.
5. Write atomically: exclusive temporary file in the destination directory, mode `0600`,
   write, flush, `fsync`, `os.replace`, `fsync` directory.
6. Re-read, validate, and verify before reporting success.
7. On failure, remove the temporary file and leave no usable keyfile.

## Portability

The filename, extension, directory, timestamps, and filesystem metadata do not affect
parsing, verification, or generation. Copying the exact 144 bytes to another compatible
installation, together with the passphrase, is sufficient. No separate verification
artifact is required.

## Versioning

- `format_version` is exactly `1` for this release.
- Any other version raises `UnsupportedVersionError`.
- Changing the layout, tag computation, or field meaning requires a new format version and
  new vectors. In-place reinterpretation is prohibited.
