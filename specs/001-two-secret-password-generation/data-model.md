# Data Model: Two-Secret Password Generation

**Feature**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)
**Created**: 2026-12-03

This document is the canonical source for entity fields and their constraints for Feature
001. Byte-level formats are defined in the
[cryptographic architecture](../../docs/cryptographic-architecture.md) and the
[password generation specification](../../docs/password-generation-spec.md); this document
names the fields that implementation tasks must validate.

## Scope note

Feature 001 is a library feature. All entities are in-memory except `Keyfile`, which is
persisted as a 144-byte file. There is no vault, backup, profile store, or database in this
feature. `ServiceProfile` is an in-memory value object; profile persistence and history are
deferred to the vault feature.

## Entity: MasterPassphrase

The user-remembered secret. Never persisted, never logged, never included in an exception
message.

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `text` | `str` | 12–1024 Unicode code points and at most 4096 UTF-8 bytes, measured on the input before NFC; no trimming; NFC applied after validation | A passphrase that meets the bounds but matches the documented weak heuristic produces a non-blocking warning (FR-001, SC-014) |

Rules:

- Validation uses the code-point count and UTF-8 byte length of the user's input before NFC
  normalization. NFC is applied after validation; the stored form is NFC UTF-8.
- A passphrase shorter than 12 code points, longer than 1024 code points, or longer than
  4096 UTF-8 bytes is rejected.
- A whitespace-only passphrase shorter than 12 code points is rejected. A whitespace-only
  passphrase that meets the bounds is accepted and MUST trigger the weak-passphrase warning;
  the passphrase is never trimmed.
- The passphrase is held in a dedicated wrapper that stores NFC UTF-8 bytes in a mutable
  buffer, overwrites that buffer on `close()` on a best-effort basis, and does not expose the
  secret through `__repr__`, `__str__`, or an exception message. Python may retain copies in
  memory, swap, or crash dumps; erasure is not guaranteed.

## Entity: PassphraseWarning

The non-blocking result of `assess_passphrase` for a passphrase that already meets the
`MasterPassphrase.text` bounds. It is advisory only and never blocks keyfile creation,
verification, or generation.

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `is_weak` | `bool` | `True` exactly when `reasons` is non-empty; `False` otherwise | Warning-only; never causes rejection (FR-001, SC-014) |
| `reasons` | `tuple[str, ...]` | Zero to four distinct values from the closed set `SHORT`, `LOW_VARIETY`, `REPEATED_PATTERN`, `COMMON_PHRASE`; no duplicates; emitted in that documented order | Stable codes only; never contains the passphrase or any substring of it |

Rules:

- `assess_passphrase` returns a `PassphraseWarning` for every passphrase that meets the
  bounds. It never raises for weakness and never changes the passphrase used for derivation.
- The reason codes correspond exactly to the R-16 heuristics: fewer than 16 code points
  (`SHORT`), fewer than 6 distinct code points (`LOW_VARIETY`), a repeated pattern covering
  at least 8 consecutive code points (`REPEATED_PATTERN`), and a match in the bundled
  `weak_passphrases.txt` list (`COMMON_PHRASE`).
- The result MUST NOT contain the passphrase, a raw substring of it, or any derived key
  material. The boolean and the stable codes are the only outputs.

## Entity: Keyfile

A fixed 144-byte binary record (`MKEYFILE` v1). The canonical layout is architecture
Section 7.1.

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `magic` | 8 ASCII bytes | Exactly `MKEYFILE` | Identifies the format |
| `format_version` | `u16be` | Exactly `1` | Unsupported versions are refused |
| `flags` | `u16be` | Exactly `0` | Reserved; nonzero is invalid |
| `kdf_id` | `u8` | Exactly `1` | Argon2id |
| `kdf_version` | `u8` | Exactly `19` | Argon2 v1.3 |
| `time_cost` | `u32be` | 3–10 inclusive | Validated before derivation |
| `memory_cost` | `u32be` | 65536–1048576 KiB inclusive; multiple of 1024 | Validated before derivation |
| `parallelism` | `u8` | 1–8 inclusive | Validated before derivation |
| `salt` | 16 bytes | Exactly 16 bytes; CSPRNG output; unique per keyfile | Stored in the clear |
| `key_material` | 32 bytes | Exactly 32 bytes; CSPRNG output | 256 bits of independent randomness |
| `verification_tag` | 32 bytes | Exactly 32 bytes | HMAC-SHA-256 over bytes 0–79 |
| `integrity_tag` | 32 bytes | Exactly 32 bytes | HMAC-SHA-256 over bytes 0–111 |

Rules:

- Total size is exactly 144 bytes; any other size is a format error for v1.
- Reserved bytes at offsets 14–15 and 25–31 MUST be zero.
- The filename, extension, directory, timestamps, and filesystem metadata never affect
  parsing or verification (FR-006).
- Export and import copy the exact 144 bytes without transformation (FR-007).

## Entity: VerificationRecord

The standalone record embedded in the keyfile. It is not a separate file.

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `tag` | 32 bytes | Exactly 32 bytes | The keyfile's `verification_tag` |
| `covered_bytes` | integer range | 0–79 inclusive (80 bytes) | Header, KDF parameters, salt, and key material |

Rules:

- The record is derived from `K_pw || K_kf` and the verification label (architecture
  Section 7.4).
- It MUST NOT contain either secret in recoverable form.
- It MUST allow verification without the vault (FR-010, SC-013).

## Entity: ServiceIdentifier

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `raw` | `str` | 1–256 Unicode code points after trimming; no C0/C1 controls | Display input |
| `canonical` | `bytes` | 1–4096 UTF-8 bytes | Output of `idnorm-v1`; used in the generation context |

Rules:

- `idnorm-v1`: trim `White_Space`, NFKC, full case fold, NFC, UTF-8.
- Internal whitespace is preserved; runs are not collapsed.
- Case and surrounding whitespace do not affect the result (FR-018).

## Entity: AccountIdentifier

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `raw` | `str` | 1–320 Unicode code points after trimming; no C0/C1 controls | Display input |
| `canonical` | `bytes` | 1–4096 UTF-8 bytes | Output of `idnorm-v1`; used in the generation context |

Rules: identical procedure and consequences to `ServiceIdentifier`; the field is separate
and not interchangeable with the service field.

## Entity: PasswordPolicy

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `length` | `int` | 8–128 inclusive; default 16 | Total output characters |
| `categories` | mapping of 4 booleans | Keys `upper`, `lower`, `digits`, `symbols`; at least one `true` | Disabled categories have minimum 0 |
| `minimums` | mapping of 4 integers | Keys as above; each 0–128; sum ≤ `length`; disabled category exactly 0 | Required count per enabled category |
| `excluded` | sequence of single code points | 0–256 distinct values; each exactly one Unicode scalar value; no surrogates, C0/C1 controls, or NUL | Deduplicated and sorted by code point for encoding |
| `symbol_set_id` | `int` | Exactly `1` | Identifies the approved 28-character symbol set |

Rules:

- Every enabled category must have a non-empty allowed set after exclusions.
- Every minimum must be ≤ the size of its allowed set.
- Exclusions outside enabled categories are accepted but dropped from the canonical
  encoding.
- Invalid policies are rejected before generation; no clamping or silent repair
  (FR-029, FR-033).

## Entity: ServiceProfile

An in-memory derivation context. Persistence is out of scope for this feature.

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `service` | `str` | 1–256 code points; no C0/C1 controls | Display text; canonicalized at generation time |
| `account` | `str` | 1–320 code points; no C0/C1 controls | Display text; canonicalized at generation time |
| `policy` | `PasswordPolicy` | Must satisfy all `PasswordPolicy` constraints | — |
| `algorithm_version` | `int` | Exactly `1` for `pwdgen-v1` | Unsupported values are refused |
| `profile_version` | `int` | ≥ 1; starts at 1; increments by exactly 1 on a derivation-relevant change | FR-022 |

State transitions:

1. Create with `profile_version = 1`.
2. A change to service, account, policy, or algorithm version is derivation-relevant.
3. Before applying such a change, emit a warning and require explicit confirmation
   (FR-021).
4. After confirmation, set the new value and increment `profile_version` by 1.
5. A change that leaves canonical service bytes, canonical account bytes, canonical policy
   bytes, and algorithm version unchanged is not derivation-relevant and MUST NOT increment
   `profile_version`.

## Entity: GenerationRequest

The transient, internal input to the generator. It is not persisted and is not part of the
public API. It is constructed only after keyfile integrity, passphrase verification, and
version support have passed.

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `k_gen` | `bytes` | Exactly 32 bytes | HKDF output for `MasterKey/v1/password-generation` |
| `algorithm_version` | `int` | Exactly `1` | Must match the profile |
| `service_canonical` | `bytes` | 1–4096 bytes | `idnorm-v1` output |
| `account_canonical` | `bytes` | 1–4096 bytes | `idnorm-v1` output |
| `policy_canonical` | `bytes` | 9–1033 bytes | `policy-encode-v1` output |

Rules:

- The request is constructed only after keyfile integrity, passphrase verification, and
  version support have passed.
- The request is internal and MUST NOT be exported from the public `masterkey` package.
- The context is `LP(service_canonical) || LP(account_canonical) ||
  LP(policy_canonical) || u16be(algorithm_version)`.

## Entity: GeneratedPassword

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `value` | `str` | ASCII; 8–128 characters; exactly `PasswordPolicy.length` characters; only characters from enabled allowed sets; no excluded characters | Transient; never persisted or logged |

Rules:

- The value is returned to the caller only after the user explicitly requests display or
  copy (FR-023).
- The value MUST NOT be cached, written to disk, or included in logs (FR-024).

## Entity: VerificationResult

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `ok` | `bool` | `True` only when the verification tag matches | — |
| `error` | enum | One of `none`, `keyfile_format`, `keyfile_integrity`, `authentication`, `unsupported_version` | `authentication` does not distinguish passphrase from keyfile (FR-012) |

Rules:

- A failed result never carries a password or derived key.
- Structural and integrity failures may be specific; authentication failure is generic.

## Entity: AlgorithmVersion

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `value` | `int` | Exactly `1` for this release; any other value is refused | FR-019, FR-020 |

## Entity: KeyfileFormatVersion

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `value` | `int` | Exactly `1` for this release; any other value is refused | FR-003, FR-004 |

## Constrained Field Index

Every field below has an explicit constraint and MUST be cited by at least one implementing
task in [tasks.md](tasks.md).

| Entity.field | Constraint summary |
|---|---|
| `MasterPassphrase.text` | 12–1024 code points and ≤4096 UTF-8 bytes before NFC, no trim |
| `PassphraseWarning.is_weak` | boolean; true exactly when `reasons` is non-empty |
| `PassphraseWarning.reasons` | 0–4 distinct codes from `SHORT`, `LOW_VARIETY`, `REPEATED_PATTERN`, `COMMON_PHRASE` |
| `Keyfile.magic` | exactly `MKEYFILE` |
| `Keyfile.format_version` | exactly 1 |
| `Keyfile.flags` | exactly 0 |
| `Keyfile.kdf_id` | exactly 1 |
| `Keyfile.kdf_version` | exactly 19 |
| `Keyfile.time_cost` | 3–10 |
| `Keyfile.memory_cost` | 65536–1048576, multiple of 1024 |
| `Keyfile.parallelism` | 1–8 |
| `Keyfile.salt` | 16 bytes, unique |
| `Keyfile.key_material` | 32 bytes |
| `Keyfile.verification_tag` | 32 bytes |
| `Keyfile.integrity_tag` | 32 bytes |
| `VerificationRecord.tag` | 32 bytes |
| `VerificationRecord.covered_bytes` | bytes 0–79 |
| `ServiceIdentifier.raw` | 1–256 code points |
| `ServiceIdentifier.canonical` | 1–4096 UTF-8 bytes |
| `AccountIdentifier.raw` | 1–320 code points |
| `AccountIdentifier.canonical` | 1–4096 UTF-8 bytes |
| `PasswordPolicy.length` | 8–128 |
| `PasswordPolicy.categories` | 4 booleans, at least one true |
| `PasswordPolicy.minimums` | 4 integers 0–128, sum ≤ length, disabled = 0 |
| `PasswordPolicy.excluded` | 0–256 distinct single code points |
| `PasswordPolicy.symbol_set_id` | exactly 1 |
| `ServiceProfile.service` | 1–256 code points |
| `ServiceProfile.account` | 1–320 code points |
| `ServiceProfile.policy` | valid `PasswordPolicy` |
| `ServiceProfile.algorithm_version` | exactly 1 |
| `ServiceProfile.profile_version` | ≥ 1, increments on derivation-relevant change |
| `GenerationRequest.k_gen` | 32 bytes |
| `GenerationRequest.algorithm_version` | exactly 1 |
| `GenerationRequest.service_canonical` | 1–4096 bytes |
| `GenerationRequest.account_canonical` | 1–4096 bytes |
| `GenerationRequest.policy_canonical` | 9–1033 bytes |
| `GeneratedPassword.value` | ASCII, 8–128 chars, equals policy length |
| `VerificationResult.ok` | boolean |
| `VerificationResult.error` | enum of five values |
| `AlgorithmVersion.value` | exactly 1 |
| `KeyfileFormatVersion.value` | exactly 1 |

## Deferred Entities

The following are defined in the
[vault and backup specification](../../docs/vault-and-backup-spec.md) and are explicitly
out of scope for Feature 001:

- `Vault` and `VaultContent`
- `Backup` and `BackupContent`
- `ProfileHistory` snapshots
- `Preferences`
- `RollbackMarker`

No task in Feature 001 may implement, persist, or test these entities except to assert that
they are not created.
