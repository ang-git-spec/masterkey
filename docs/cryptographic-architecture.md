# MasterKey Cryptographic Architecture

**Status**: Draft for Phase 2 review. Decisions D-01 to D-10 and V-01 to V-09 are approved;
the document does not by itself authorize implementation.

**Version**: 0.1.2
**Created**: 2026-12-02
**Last updated**: 2026-12-03
**Owner**: MasterKey project owner
**Author**: OpenCode
**Review status**: Decisions D-01 to D-10 approved 2026-12-02; V-01 to V-09 approved
2026-12-03; project-owner security review completed and approved 2026-12-03. External
independent review is recommended before release and is not recorded here.

## 1. Purpose and Scope

This document defines the cryptographic architecture for MasterKey version 1.0. It is the
technical reference for the two-secret model, keyfile verification, deterministic password
generation, key separation, versioning, and the initial test-vector structure.

It is subordinate to:

- [MasterKey Constitution](../.specify/memory/constitution.md)
- [PROJECT_SPEC.md](../PROJECT_SPEC.md)
- [Feature 001 specification](../specs/001-two-secret-password-generation/spec.md)

Where those documents conflict, the constitution wins. Section 19 records resolved
conflicts and decision status.

The algorithms named here are the constitution's baseline proposal: Argon2id, HKDF,
HMAC-SHA-256, AES-256-GCM, and a cryptographically secure random source. Argon2id and the
HKDF construction are approved by decisions D-01 and D-02. Remaining algorithm choices,
including AES-256-GCM vault usage, remain subject to Phase 2 approval. All of them remain
subject to independent review before implementation.

### 1.1 Normative language

`MUST`, `MUST NOT`, `SHOULD`, and `MAY` are used as in RFC 2119.

### 1.2 Non-goals

This document does not define the user interface, the exact vault JSON schema, packaging,
or recovery procedures. It does not claim protection against a compromised operating
system, malware, keyloggers, clipboard monitors, or physical attacks.

## 2. Design Principles

1. **Two secrets, no single point of failure.** Password derivation requires both the
   master passphrase and the keyfile.
2. **Deterministic by construction.** A pure function of explicit inputs and version
   identifiers produces every password. No ambient state, time, locale, or randomness is
   used at generation time.
3. **Explicit versioning.** Formats, KDF parameters, canonicalization, labels, and the
   generation algorithm carry version identifiers. Unsupported versions fail closed.
4. **Domain separation everywhere.** Every key and pseudorandom stream has a unique,
   documented, versioned purpose label.
5. **Established primitives only.** Argon2id, HKDF-SHA-256, HMAC-SHA-256, and
   AES-256-GCM come from reviewed libraries. No primitive is implemented from scratch.
6. **Fail closed.** Structural, integrity, authentication, and version errors produce no
   password and no secret-bearing diagnostic.
7. **Honest limitations.** Memory, swap, core dumps, clipboard, and host compromise are
   documented as limitations, not solved problems.
8. **Reproducibility.** An independent implementation using this document and the
   committed test vectors can reproduce the same outputs.

## 3. Conventions

- **Byte order.** All multi-byte integers in cryptographic encodings are unsigned
  big-endian (`u16be`, `u32be`, `u64be`).
- **Strings.** User-facing identifiers are Unicode strings, encoded as UTF-8 after the
  canonicalization in Section 10. Passphrases use Section 6.
- **Concatenation.** `||` means byte concatenation.
- **Length prefix.** `LP(x) = u32be(len(x)) || x`. Lengths count bytes, not characters.
- **Labels.** Domain-separation labels are ASCII byte strings with no NUL terminator and
  are treated as part of the cryptographic format. They are never localized or edited.
- **Hex.** Hexadecimal in this document is lowercase and unprefixed.
- **Constant-time comparison.** All authentication tags are compared with a constant-time
  function such as `hmac.compare_digest`, never with `==`.
- **Secrets.** Passphrase bytes, key material, derived keys, and generated passwords are
  never logged, formatted into general strings, or persisted.

## 4. Version Registry

| Identifier | Version | Meaning |
|---|---|---|
| `MKEYFILE` | 1 | Keyfile binary layout |
| `argon2id-v1` | 1 | Argon2id variant, version 19, and allowed parameter ranges |
| `hkdf-sha256-v1` | 1 | HKDF-SHA-256 construction and label registry |
| `passphrase-encoding-v1` | 1 | Passphrase normalization and encoding |
| `idnorm-v1` | 1 | Service and account identifier canonicalization |
| `policy-encode-v1` | 1 | Password policy canonical byte encoding |
| `pwdgen-v1` | 1 | Deterministic password-generation algorithm |
| `vault-format-v1` | 1 | Vault envelope (provisional, later feature) |
| `backup-format-v1` | 1 | Backup envelope (provisional, later feature) |

Rules:

1. A reader MUST reject an unknown or unsupported version instead of guessing or
   substituting a default.
2. Any change to input encoding, canonicalization, key derivation, labels, parameter
   semantics, policy encoding, or character selection MUST create a new algorithm version
   and a new test-vector set.
3. Algorithm version 1 is the only supported generation version in the initial release.
4. Keyfiles carry their format version and KDF parameters. Profiles carry the algorithm
   version used for generation.
5. Adding fields in reserved space still requires a format-version change if the bytes
   affect parsing, validation, or derivation.

## 5. Key Hierarchy

```
passphrase --NFC/UTF-8--> P
P --Argon2id(keyfile salt, params)--> K_pw (32)

K_kf (32) --+
            +--> IKM = K_pw || K_kf
                 |
                 +--HKDF(salt_ctx(L_verify), info=L_verify)--> K_verify --> HMAC --> verification_tag
                 +--HKDF(salt_ctx(L_gen),    info=L_gen)   --> K_gen    --> HMAC stream --> password
                 +--HKDF(salt_ctx(L_vault),  info=L_vault) --> K_vault  --> AES-256-GCM --> vault
                 +--HKDF(salt_ctx(L_backup), info=L_backup)--> K_backup --> AES-256-GCM --> backup

K_kf --HKDF(salt_ctx(L_int), info=L_int)--> K_int --> HMAC --> integrity_tag
```

- `K_pw` is the Argon2id output for the passphrase under the keyfile's salt and
  parameters.
- `K_kf` is the 256-bit random keyfile payload.
- `IKM` is `K_pw || K_kf` (64 bytes).
- `K_verify`, `K_gen`, `K_vault`, and `K_backup` are independent 32-byte subkeys. Each uses
  a unique per-context salt `salt_ctx(label)` and a distinct HKDF `info` label. They MUST
  NOT be reused for another purpose.
- `salt_ctx(label) = SHA-256("MasterKey/v1/hkdf-salt" || keyfile_salt || label)`. The
  keyfile salt is fixed at 16 bytes, so this encoding is unambiguous.
- `K_int` is derived from `K_kf` alone so accidental keyfile corruption can be detected
  before prompting for the passphrase.

Key lifetimes:

| Key | Lifetime | Storage |
|---|---|---|
| `K_pw` | One verification or generation operation | Memory only, best-effort zeroization |
| `K_kf` | Keyfile load and operation | Keyfile and memory only |
| `K_verify` | One verification | Memory only |
| `K_gen` | Unlock session or one operation | Memory only |
| `K_vault` | Vault operation or session | Memory only |
| `K_backup` | Backup or restore operation | Memory only |
| `K_int` | Keyfile validation | Memory only |

## 6. Passphrase Processing (`passphrase-encoding-v1`)

1. Reject an empty passphrase.
2. Reject a passphrase shorter than 12 Unicode code points (FR-001).
3. Reject a passphrase longer than 1024 Unicode code points or 4096 UTF-8 bytes. This
   bound prevents resource abuse; it is a validation limit, not a strength claim.
4. Apply Unicode NFC normalization.
5. Encode as UTF-8 without a terminator.
6. Do not trim. Leading and trailing spaces are part of the secret.

The code-point and UTF-8 byte bounds in steps 2-3 are measured on the user's input before
NFC normalization. NFC is applied only after validation.

Notes:

- NFC makes canonically equivalent input sequences produce the same key. This behavior is
  intentional and versioned. A change to normalization requires a new
  `passphrase-encoding` version and a new algorithm version.
- A whitespace-only passphrase that meets the length minimum is accepted but MUST trigger
  the weak-passphrase warning described in Section 6.1.
- The passphrase MUST NOT be written to disk, logs, configuration, command-line
  arguments, environment variables, or error messages.

### 6.1 Weak-passphrase warning

The warning is non-blocking and MUST NOT reveal the passphrase. Proposed v1 heuristics:

- length below 16 code points;
- a single repeated character or a short repeated pattern;
- a small set of distinct characters;
- membership in a bundled list of common passwords or common phrases.

The exact heuristic and bundled word list are defined in the implementation plan
(`specs/001-two-secret-password-generation/research.md`, R-16). Warnings are advisory; the
12-code-point minimum and the 1024-code-point / 4096-byte maximum are the only hard length
rules. A whitespace-only passphrase below the minimum is rejected; one that meets the bounds
is accepted and warns.

## 7. Keyfile Format (`MKEYFILE` v1)

### 7.1 Layout

The keyfile is a fixed 144-byte binary record.

| Offset | Size | Field | Encoding | v1 value / meaning |
|---|---|---|---|---|
| 0 | 8 | `magic` | ASCII | `MKEYFILE` |
| 8 | 2 | `format_version` | u16be | `1` |
| 10 | 2 | `flags` | u16be | `0`; reserved, must be zero |
| 12 | 1 | `kdf_id` | u8 | `1` = Argon2id |
| 13 | 1 | `kdf_version` | u8 | `19` (Argon2 v1.3) |
| 14 | 2 | `reserved` | u16be | `0` |
| 16 | 4 | `time_cost` | u32be | default `3` |
| 20 | 4 | `memory_cost` | u32be | default `65536` KiB (64 MiB) |
| 24 | 1 | `parallelism` | u8 | default `4` |
| 25 | 7 | `reserved` | bytes | `0` |
| 32 | 16 | `salt` | bytes | CSPRNG output, unique per keyfile |
| 48 | 32 | `key_material` | bytes | 256 bits of CSPRNG output |
| 80 | 32 | `verification_tag` | bytes | HMAC-SHA-256, Section 7.4 |
| 112 | 32 | `integrity_tag` | bytes | HMAC-SHA-256, Section 7.3 |

Total size: 144 bytes. The header is bytes 0-31.

### 7.2 Generation Procedure

1. Generate `salt` with 16 bytes from a cryptographically secure source
   (`secrets.token_bytes` or equivalent).
2. Generate `key_material` with 32 bytes from the same source.
3. Select KDF parameters within the ranges in Section 8.3.
4. Derive `K_int` from `K_kf`. This is possible before the passphrase exists.
5. Obtain and validate the passphrase (Section 6).
6. Derive `K_pw`, then `K_verify`.
7. Compute `verification_tag` over bytes 0-79 plus the label (Section 7.4).
8. Compute `integrity_tag` over bytes 0-111, including `verification_tag`.
9. Write atomically to a temporary file in the destination directory, flush, replace the
   target, and set permissions to `0600`. The containing directory SHOULD be `0700`.
10. Re-read the new keyfile, validate it, and verify the passphrase before reporting
    success.

A failure at any step MUST produce no usable keyfile and no password. Partial files MUST
be removed.

### 7.3 Integrity Tag

Let `L_int = "MasterKey/v1/keyfile-integrity"`.

`K_int = HKDF-SHA-256(ikm = K_kf, salt = salt_ctx(L_int), info = L_int, length = 32)`

`integrity_tag = HMAC-SHA-256(K_int, "MasterKey/v1/keyfile-integrity-tag" || B[0:112])`

where `B[0:112]` is the keyfile with the integrity tag field excluded.

Purpose: detect accidental truncation, bit flips, and media corruption before expensive
key derivation. Because `K_int` is derived from material stored in the same file, an
attacker who can rewrite the keyfile can also recompute this tag. It is not an
authentication mechanism and MUST NOT be described as one.

### 7.4 Verification Tag

Let `L_verify = "MasterKey/v1/keyfile-verification"`.

`K_verify = HKDF-SHA-256(ikm = K_pw || K_kf, salt = salt_ctx(L_verify), info = L_verify,
length = 32)`

`verification_tag = HMAC-SHA-256(K_verify,
"MasterKey/v1/keyfile-verification-tag" || B[0:80])`

where `B[0:80]` covers the header, salt, and key material, including the KDF parameters.

Properties:

- A wrong passphrase produces a different `K_pw`, hence a different tag.
- A different keyfile with the same passphrase produces a different `K_kf` and salt,
  hence a different tag.
- Changing KDF parameters, salt, key material, format version, or flags changes the
  message or the key and invalidates the tag.
- The tag is not reversible and does not contain either secret in recoverable form.

The tag enables an offline passphrase-guessing oracle for anyone who possesses the
keyfile. This is an accepted consequence of standalone verification and is analyzed in the
[threat model](threat-model.md). Argon2id cost is the defense.

### 7.5 Validation Order

1. Read the file with a bounded read; reject sizes other than 144 bytes for v1.
2. Check `magic`, `format_version`, `flags`, `kdf_id`, `kdf_version`, and reserved bytes.
3. Validate KDF parameters against Section 8.3. Reject out-of-range values.
4. Derive `K_int`; recompute and compare `integrity_tag` in constant time.
5. Validate the passphrase (Section 6).
6. Derive `K_pw` and `K_verify`; recompute and compare `verification_tag` in constant
   time.
7. Use `K_kf` only after all checks pass.

Structural failures and integrity failures MAY be reported specifically because they do
not identify which secret was wrong. A verification-tag mismatch MUST return the single
generic authentication failure defined in Section 15.

### 7.6 Portability

The filename, extension, directory, timestamps, and filesystem metadata do not affect
parsing, verification, or generation. Copying the 144 bytes to another compatible
installation is sufficient, together with the passphrase. No separate verification
artifact is required, consistent with Feature 001 FR-010 and SC-015.

## 8. Argon2id (`argon2id-v1`)

### 8.1 Library

Use `argon2-cffi` and its low-level `hash_secret_raw` function. Do not implement Argon2.
The call shape is:

`hash_secret_raw(secret, salt, time_cost, memory_cost, parallelism, hash_len, type, version)`

with `type = Type.ID` and `version = 19`.

### 8.2 Default Parameters

| Parameter | Default | Notes |
|---|---|---|
| Variant | Argon2id (`Type.ID`) | Hybrid data-independent/data-dependent |
| Argon2 version | `19` (0x13) | Current Argon2 v1.3 |
| `salt` | 16 bytes | Unique per keyfile, stored in the keyfile |
| `hash_len` | 32 bytes | 256-bit `K_pw` |
| `time_cost` | 3 | Iterations |
| `memory_cost` | 65536 KiB (64 MiB) | RFC 9106 low-memory profile |
| `parallelism` | 4 | Lanes/threads |

These defaults follow the RFC 9106 low-memory profile and the `argon2-cffi` guidance that
16-byte salts are sufficient and that cost should be raised until it fits the time budget.
They are a starting point, not a guarantee.

### 8.3 Allowed Ranges and Validation

Stored parameters MUST be validated before use to prevent denial of service and version
confusion:

| Parameter | Allowed range | Validation |
|---|---|---|
| `time_cost` | 3 to 10 | Integer, inclusive |
| `memory_cost` | 65536 to 1048576 KiB | Integer, multiple of 1024 |
| `parallelism` | 1 to 8 | Integer, inclusive |
| `kdf_id` / `kdf_version` | `1` / `19` | Exact match for v1 |

Out-of-range values MUST be rejected as an unsupported or invalid keyfile. The reader MUST
NOT clamp, cap, or silently substitute parameters, because that would change every derived
password.

### 8.4 Calibration

At keyfile creation, the application SHOULD calibrate within the allowed ranges to a target
of approximately 0.5 to 1.0 seconds per derivation on the reference platform, using a
documented benchmark procedure. Calibration results are stored in the keyfile.

Parameters are fixed for the life of the keyfile. Changing them changes `K_pw` and
therefore every generated password. Recalibration MUST create a new keyfile and MUST be
presented as a password-changing event. In-place parameter changes are prohibited.

### 8.5 Limitations

- Argon2id raises the cost of offline guessing; it does not make a weak passphrase strong.
- The keyfile's 256-bit entropy means an attacker who lacks the keyfile cannot mount a
  passphrase-guessing attack against the vault or keyfile verification, even with the
  passphrase.
- An attacker who has the keyfile can test passphrase guesses at the calibrated cost.
- Memory-hardness depends on the library, platform, and available RAM. The project makes
  no claim about resistance to specialized hardware beyond the documented cost.

## 9. HKDF and Domain Separation (`hkdf-sha256-v1`)

### 9.1 Construction

HKDF is HKDF-SHA-256 as defined by RFC 5869, using the `cryptography` library's `HKDF`
class with `algorithm = hashes.SHA256()`, a 32-byte output, `salt = salt_ctx(label)` as
defined in Section 5, and the same label as `info`.

HKDF MUST NOT be used for password storage or as a password-hashing function.

### 9.2 Label Registry

| Label (ASCII) | IKM | Output | Purpose |
|---|---|---|---|
| `MasterKey/v1/keyfile-integrity` | `K_kf` | `K_int` | Integrity tag |
| `MasterKey/v1/keyfile-verification` | `K_pw \|\| K_kf` | `K_verify` | Verification tag |
| `MasterKey/v1/password-generation` | `K_pw \|\| K_kf` | `K_gen` | Password stream |
| `MasterKey/v1/vault-encryption` | `K_pw \|\| K_kf` | `K_vault` | Vault AEAD |
| `MasterKey/v1/backup-encryption` | `K_pw \|\| K_kf` | `K_backup` | Backup AEAD |

Additional labels used inside the password stream:

| Label (ASCII) | Purpose |
|---|---|
| `MasterKey/v1/password-stream` | HMAC input prefix for fill and shuffle phases |
| `MasterKey/v1/keyfile-integrity-tag` | HMAC input prefix for the integrity tag |
| `MasterKey/v1/keyfile-verification-tag` | HMAC input prefix for the verification tag |

Associated-data labels (not HKDF inputs):

| Label (ASCII) | Purpose |
|---|---|
| `MasterKey/v1/vault-aad` | Prefix of the vault AEAD associated data (V-01) |
| `MasterKey/v1/backup-aad` | Prefix of the backup AEAD associated data (V-02) |

Rules:

1. Labels are unique and MUST NOT be reused for a different purpose.
2. Labels include the major version and MUST change when the construction changes.
3. Labels are part of the cryptographic format and are covered by test vectors.
4. Subkeys are independent; reusing one subkey for two purposes is prohibited.
5. Each HKDF context uses a unique salt `salt_ctx(label)` derived from the per-keyfile
   salt and the context label. The keyfile salt is unique per keyfile and the label is
   unique per context, so every context has both a unique salt and a distinct `info`
   input. This satisfies the constitution's unique-salt requirement without adding secret
   material. Decision D-02 records the exact construction for approval.
6. Associated-data labels are domain-separation prefixes, not HKDF inputs. They MUST NOT be
   passed to HKDF and MUST NOT be reused as an HKDF `info` or `salt_ctx` label.

## 10. Identifier Canonicalization (`idnorm-v1`)

Service and account identifiers are canonicalized identically:

1. Trim leading and trailing characters with the Unicode `White_Space` property.
2. Apply Unicode NFKC normalization.
3. Apply Unicode full case folding (`str.casefold()`).
4. Apply Unicode NFC normalization.
5. Encode as UTF-8.

Rules and limits:

- Internal whitespace is preserved. Runs are not collapsed, because collapsing could merge
  distinct identifiers.
- Reject identifiers that are empty after trimming.
- Reject identifiers containing Unicode C0 or C1 control characters or NUL.
- Limit service identifiers to 1-256 Unicode code points and account identifiers to
  1-320 code points.
- A service and account pair is the unit of identity. The same text in different fields is
  not interchangeable.

Consequences that MUST be documented to users:

- Case folding merges identifiers that differ only by case, per Feature 001 FR-018.
- Case folding can merge distinct strings, for example German `ß` with `ss`, and NFKC can
  merge compatibility characters such as full-width forms.
- Unicode tables change across releases. Canonicalization is versioned as `idnorm-v1`, and
  supported Python versions MUST be pinned and tested so that a given input canonicalizes
  identically. If a runtime change alters canonicalization for an input, the algorithm
  version MUST be bumped; silently changing output is prohibited.
- Homoglyph and confusable characters are not detected in v1. Two visually similar
  identifiers may be distinct or may collide. This is a usability and phishing risk, not
  a cryptographic break.

Canonicalization test vectors MUST include: ASCII case variants, surrounding whitespace,
non-breaking space, composed versus decomposed accents, `ß`, Turkish dotted and dotless
`i`, Kelvin sign, full-width Latin letters, and emoji with variation selectors.

## 11. Deterministic Password Generation (`pwdgen-v1`)

### 11.1 Inputs

1. `K_gen` (32 bytes).
2. `algorithm_version` (v1).
3. Canonical service identifier bytes.
4. Canonical account identifier bytes.
5. Canonical policy bytes (Section 12).
6. Documented default symbol set (Section 12.2).

### 11.2 Context Message

```
ctx = LP(service_canonical)
   || LP(account_canonical)
   || LP(policy_canonical)
   || u16be(algorithm_version)
```

`LP(x) = u32be(len(x)) || x`.

### 11.3 Keystream

For phase `0x01` (fill) or `0x02` (shuffle) and counter `i`:

```
block(phase, i) = HMAC-SHA-256(
    K_gen,
    "MasterKey/v1/password-stream" || phase || ctx || u64be(i)
)
```

Blocks are concatenated in increasing `i` starting at 0. The phase byte and counter ensure
that fill and shuffle consume independent stream segments. The counter is 64-bit, so the
stream is effectively unbounded for the supported password lengths.

### 11.4 Unbiased Index Selection

To select a uniform index in `[0, n)` for `n >= 1`:

1. Read the next 32-bit big-endian word `x`.
2. Compute `limit = 2^32 - (2^32 mod n)`.
3. If `x >= limit`, discard `x` and repeat.
4. Return `x mod n`.

This rejection method removes modulo bias. The expected number of draws is below 2 for all
supported `n`. The implementation MUST NOT use `x % n` without the rejection bound.

### 11.5 Construction

1. Validate the policy (Section 12.3). Reject invalid policies before reading any stream.
2. Build the allowed set for each enabled category by removing excluded characters.
3. Create a slot list:
   - For each enabled category in the fixed order uppercase, lowercase, digits, symbols,
     append `min[category]` slots tagged with that category.
   - Append `length - sum(min)` slots tagged `any`.
4. Fill category slots by uniform selection from that category's allowed set.
5. Fill `any` slots by uniform selection from the union of all enabled allowed sets,
   sorted by Unicode code point.
6. Shuffle all positions with Fisher-Yates:
   for `i` from `length - 1` down to `1`, choose `j` uniformly in `[0, i]` and swap.
7. Encode the result as ASCII. All v1 categories are ASCII, so length equals byte count.

The fixed category order, sorted allowed sets, and deterministic stream make the result a
pure function of the inputs.

Distribution note: the construction guarantees minimum counts and unbiased selection at
each decision. It is not claimed to be uniform over the set of all policy-satisfying
strings, because minimum slots are filled by category before the shuffle. This is a
deliberate, documented trade-off (decision D-05). Statistical tests MUST be designed
against this construction, not against a naive uniform-string model.

### 11.6 Entropy Estimate

A conservative estimate for display purposes is the sum of `log2` of the size of the set
used for each slot, before the shuffle. The shuffle does not add entropy beyond the
keystream. The estimate MUST be labeled as approximate, MUST ignore the 256-bit key
ceiling, and MUST NOT be presented as a security guarantee. Policies estimated below 60
bits SHOULD warn the user.

## 12. Password Policy Model (`policy-encode-v1`)

### 12.1 Scope

Version 1 supports:

- length;
- uppercase, lowercase, digits, symbols on or off;
- excluded characters;
- a minimum count for each enabled category.

Custom allowed sets and per-category maximums are deferred to a later profile-management
feature, as recorded in the Feature 001 clarifications.

### 12.2 Character Sets

| Category | v1 set | Size |
|---|---|---|
| Uppercase | `ABCDEFGHIJKLMNOPQRSTUVWXYZ` | 26 |
| Lowercase | `abcdefghijklmnopqrstuvwxyz` | 26 |
| Digits | `0123456789` | 10 |
| Symbols | `!#$%&()*+,-./:;<=>?@[]^_{|}~` | 28 |

The symbol set deliberately excludes quotes, backslash, backtick, and space. It is a
documented v1 constant (`symbol_set_id = 1`). Changing it requires a new algorithm version.

### 12.3 Validation Rules

- Length is an integer from 8 to 128 inclusive. The default is 16.
- At least one category is enabled.
- Every minimum is a non-negative integer.
- A disabled category MUST have a minimum of 0. Non-zero minima for disabled categories are
  rejected rather than silently ignored.
- The sum of minima MUST NOT exceed the length.
- For each enabled category, the minimum MUST NOT exceed the number of available characters
  after exclusions.
- Excluded characters are deduplicated and sorted by code point. Exclusions that are not in
  any enabled category are dropped from the canonical encoding because they cannot affect
  output. At most 256 excluded code points are accepted.
- A policy that leaves any enabled category with no available characters is invalid.
- Invalid policies MUST be rejected before any password is produced (FR-029, FR-033).

### 12.4 Canonical Encoding

```
policy_canonical =
    u8  length
 || u8  category_flags        (bit 0 upper, 1 lower, 2 digits, 3 symbols)
 || u8  min_upper
 || u8  min_lower
 || u8  min_digits
 || u8  min_symbols
 || u8  symbol_set_id         (1)
 || u16be exclusion_count
 || u32be excluded_codepoint[0..count-1]   (ascending, unique)
```

Only the canonical encoding is used in `ctx`. Two policies that differ only in
non-derivation-relevant formatting canonicalize to the same bytes and therefore produce the
same password. Any derivation-relevant change changes the encoding and the output.

## 13. Vault Encryption (Provisional, `vault-format-v1`)

The encrypted vault is a later feature; this section fixes the cryptographic rules that the
vault design must follow.

- Key: `K_vault`, 32 bytes, derived as in Section 9. It MUST NOT be reused for password
  generation, verification, or backups.
- Cipher: AES-256-GCM from the `cryptography` library.
- Nonce: 12 random bytes from a cryptographically secure source for every encryption
  operation. Nonces MUST NEVER repeat under the same key. The design bounds the number of
  encryptions under one key to well below `2^32` and fails closed if the bound is reached.
- Tag: 16 bytes, appended by the AEAD implementation. The tag MUST be verified before any
  plaintext is consumed or parsed.
- Associated data: the 91-byte canonical encoding approved as V-01 and defined in
  [vault-and-backup-spec.md](vault-and-backup-spec.md) Section 5.2. It binds the envelope
  version, vault identity, generation, keyfile identity, and KDF profile. It MUST be
  unambiguous and reproduction-tested.
- Contents: profiles, account identifiers, policies, profile versions, algorithm versions,
  and preferences. The vault MUST NOT contain the master passphrase, raw keyfile bytes,
  derived keys, or generated passwords.
- Persistence: atomic temporary-file write, flush, replace, `0600` file permissions,
  `0700` directory. A previous valid state SHOULD be retained for recovery.
- Failure: an authentication-tag failure returns a generic error and reveals no plaintext.
- Limitation: AES-256-GCM detects modification but does not prevent deletion, rollback, or
  replacement with an older valid vault. Documented in the threat model. A local
  last-seen-version marker MAY provide best-effort rollback warning; it is not a defense
  against an attacker who controls the filesystem.

## 14. Backup Encryption (Provisional, `backup-format-v1`)

Backups use `K_backup` and the same AEAD rules as the vault, with a distinct label and key.
The associated data is the 116-byte canonical encoding approved as V-02 and defined in
[vault-and-backup-spec.md](vault-and-backup-spec.md) Section 8.2. A backup MUST NOT contain
key material or the passphrase. Restoring a backup requires the passphrase, the original
keyfile, and a compatible algorithm version. Backup files use `0600` permissions. Backup
theft is analyzed in the threat model.

## 15. Verification Flow and Error Behavior

### 15.1 Setup

1. Validate the passphrase.
2. Generate salt and key material.
3. Select and store KDF parameters.
4. Derive `K_int` and `K_verify`.
5. Build and write the keyfile atomically.
6. Re-read and verify.
7. Return success without logging secrets.

### 15.2 Unlock and Verification

1. Parse the keyfile and validate structure and versions.
2. Verify the integrity tag.
3. Derive `K_pw` with the stored parameters.
4. Derive `K_verify` and compare the verification tag in constant time.
5. On success, derive only the subkeys needed for the current operation.
6. On failure, return a generic authentication error and produce no output.

### 15.3 Error Classes

| Class | Meaning | Allowed user message |
|---|---|---|
| `KeyfileFormatError` | Wrong size, magic, version, flags, or parameter range | "This is not a supported MasterKey keyfile." |
| `KeyfileIntegrityError` | Integrity tag mismatch | "The keyfile is damaged or has been modified." |
| `AuthenticationError` | Verification tag mismatch | "Authentication failed. The passphrase or keyfile is incorrect." |
| `PolicyError` | Invalid policy | Specific, actionable policy message |
| `UnsupportedVersionError` | Unknown algorithm or format version | "This version is not supported by this release." |

`AuthenticationError` MUST NOT distinguish a wrong passphrase from a wrong keyfile, and
MUST NOT include key material, derived values, or offsets. All errors fail closed and
produce no password.

### 15.4 Timing

The verification path runs Argon2id before the tag comparison for both wrong-passphrase
and wrong-keyfile cases, so those failures have the same cost profile. Structural and
integrity failures may return earlier; they reveal file validity, not which secret was
wrong. Tag comparison uses a constant-time function.

## 16. Memory and Clipboard Limitations

### 16.1 Python Memory

Python cannot guarantee secure erasure:

- `str` and `bytes` are immutable and may be copied by the interpreter, libraries, or
  garbage collection.
- `bytearray` can be overwritten, but copies may already exist in frames, buffers, or
  library internals.
- Argon2, HKDF, HMAC, and AES-GCM libraries copy inputs and outputs internally. MasterKey
  cannot zero those copies.
- Interpreter arenas may retain freed memory.
- Secrets can reach swap, hibernation images, core dumps, crash reporters, debuggers,
  `ptrace`, and `/proc/<pid>/mem` for same-user processes.
- The operating system, firmware, and hardware are outside MasterKey's control.

Mitigations (best effort, not guarantees):

- Keep secrets in the smallest possible scope and avoid unnecessary copies.
- Prefer `bytearray` for derived keys and overwrite it when done.
- Avoid f-strings, `repr`, exception messages, and logging that include secret values.
- Clear sensitive interface fields when the session locks.
- Recommend disabling core dumps for the application process and document how.
- Document swap and hibernation risk; full-disk encryption is an operating-system
  responsibility.

### 16.2 Clipboard

- Copying is an explicit user action. Generated passwords are not placed on the clipboard
  automatically.
- Default clear delay is 30 seconds, configurable.
- Clearing MUST occur only if the clipboard still contains the copied password; a
  different value is left untouched.
- Clearing is best effort. Clipboard managers, other applications, display servers, input
  methods, and accessibility tools may retain or observe the value.
- On Wayland and X11, clipboard behavior differs; the implementation MUST document tested
  environments and MUST NOT claim that clipboard contents are protected.
- Session lock SHOULD clear the clipboard if it still matches the copied password.

## 17. Test Vector Specification

### 17.1 Location and Format

Committed vectors are planned under `tests/vectors/v1/`. Each vector is a UTF-8 JSON file
with a stable schema. Binary values are lowercase hexadecimal strings with an explicit
byte length where ambiguity is possible.

Illustrative structure (values are placeholders, not real vectors):

```json
{
  "vector_format_version": 1,
  "vector_id": "pwdgen/v1/example-001",
  "vector_kind": "password-generation",
  "description": "Fictitious service and account; fixed test keyfile",
  "status": "draft",
  "algorithm_version": 1,
  "keyfile_format_version": 1,
  "canonicalization_version": "idnorm-v1",
  "provenance": "independent reference implementation; reviewed by <name>",
  "inputs": {
    "kdf_parameters": {
      "type": "argon2id",
      "version": 19,
      "time_cost": 3,
      "memory_cost": 65536,
      "parallelism": 4
    },
    "passphrase": "correct horse battery staple",
    "keyfile_hex": "<288 hex characters>",
    "service": "Example Mail",
    "account": "alice@example.invalid",
    "policy": {
      "length": 16,
      "categories": ["upper", "lower", "digits", "symbols"],
      "excluded": [],
      "minimums": {"upper": 1, "lower": 1, "digits": 1, "symbols": 1}
    }
  },
  "expected": {
    "canonical_service_hex": "<hex>",
    "canonical_account_hex": "<hex>",
    "policy_canonical_hex": "<hex>",
    "k_pw_hex": "<64 hex characters>",
    "k_gen_hex": "<64 hex characters>",
    "password": "<16 ASCII characters>"
  },
  "notes": "Synthetic fixture; never use as a real credential."
}
```

### 17.2 Required Vector Categories

| Category | Purpose | Examples |
|---|---|---|
| KDF | Validate Argon2id outputs | Default and boundary parameters |
| Keyfile | Validate exact 144-byte layout | Field-by-field construction, integrity tag |
| Verification | Validate accept and reject paths | Correct pair, wrong passphrase, wrong keyfile |
| Canonicalization | Validate `idnorm-v1` | Case, whitespace, NFKC, casefold, Unicode edge cases |
| Policy | Validate encoding and rejection | Valid matrices, impossible minima, empty categories |
| Generation | Validate exact passwords | Multiple services, accounts, policies, symbols |
| Negative | Validate fail-closed behavior | Bad magic, bad version, truncation, out-of-range KDF |
| Versioning | Validate refusal | Unknown algorithm and keyfile versions |
| Statistical | Validate bias resistance | Rejection sampler and slot selection |

### 17.3 Provenance and Review

- Vectors MUST be generated by an independent reference implementation, not by the
  application code under test.
- Vectors MUST be reviewed by a second person before the corresponding implementation is
  accepted.
- Vectors MUST be committed before the implementation they validate.
- Vectors MUST use only fictitious passphrases, services, accounts, and synthetic key
  material. Real credentials and real keyfiles are prohibited.
- Regenerating vectors requires an algorithm-version change or a documented defect
  correction; silent edits are prohibited.
- Each vector file SHOULD include a SHA-256 digest in the test manifest to detect
  accidental edits.

### 17.4 Statistical Testing

Structural arguments are primary. Statistical tests supplement them:

- Test the rejection sampler with a synthetic deterministic stream and known `n` values,
  including `n` near powers of two and `n = 1`.
- Test slot selection marginals against the construction in Section 11.5, not against a
  uniform-string model.
- Document sample size, confidence level, and acceptance threshold. Proposed starting
  point: chi-square with `alpha = 0.001` over at least one million samples per applicable
  cell.
- A statistical failure is a release blocker until explained and resolved.

## 18. Compatibility, Migration, and Change Control

1. Readers support only the versions they implement; unknown versions fail closed.
2. Profiles store `algorithm_version`. Keyfiles store `format_version` and KDF parameters.
   Vaults store their format version and associated data.
3. Changing any derivation-relevant behavior requires a new algorithm version, new test
   vectors, and a compatibility test proving old vectors still reproduce under the old
   version.
4. Downgrade is not silently allowed. A user opening an older supported version must
   receive explicit, understandable behavior, not a silent password change.
5. Migrations are explicit, tested, and documented. Keyfile parameters are never changed in
   place.
6. The project preserves historical vector sets so independent implementations can verify
   every supported version.

## 19. Resolved Conflicts and Decision Status

### 19.1 Resolved conflict: vault-based versus keyfile-based verification

`PROJECT_SPEC.md` Sections 5.4 and 10 previously described verification through the
authenticated vault. Feature 001 requires a standalone verification record embedded in the
keyfile (FR-003, FR-010, SC-013, SC-015).

On 2026-12-02 the project owner approved this task, and the documentation was updated:
`PROJECT_SPEC.md` Section 5.4 now defines embedded keyfile verification, and its Section 10
records the decision as approved. The conflict is resolved.

### 19.2 Decision status

All decisions below were approved by the project owner on 2026-12-02; D-07 was resolved on
2026-12-03 by V-01.

| ID | Decision | Approved answer | Status |
|---|---|---|---|
| D-01 | Argon2id defaults and ranges | 64 MiB, t=3, p=4; ranges in Section 8.3 | Approved 2026-12-02 |
| D-02 | HKDF context separation | `salt_ctx(label) = SHA-256(prefix \|\| keyfile_salt \|\| label)`; unique salt and `info` per context | Approved 2026-12-02 |
| D-03 | Passphrase normalization and bounds | NFC, 12-1024 code points, ≤4096 UTF-8 bytes, no trim | Approved 2026-12-02 |
| D-04 | Unicode version pinning for `idnorm-v1` | Pin supported Python versions and vector-test canonicalization | Approved 2026-12-02 |
| D-05 | Generation distribution | Constructive minima plus shuffle, not uniform over all compliant strings | Approved 2026-12-02 |
| D-06 | Default symbol set | 28-character set in Section 12.2 | Approved 2026-12-02 |
| D-07 | Vault associated data schema | Resolved by V-01 (vault specification Section 5.2) | Resolved 2026-12-03 |
| D-08 | Keyfile layout offsets | 144-byte layout in Section 7.1 | Approved 2026-12-02 |
| D-09 | Rollback detection | Best-effort local last-seen marker only | Approved 2026-12-02 |
| D-10 | Test-vector review process | Independent generation and second-person review | Approved 2026-12-02 |

### 19.3 Vault and Backup Format Decisions

The following were approved by the project owner on 2026-12-03. They are specified in
[vault-and-backup-spec.md](vault-and-backup-spec.md) and do not authorize implementation.

| ID | Decision | Status |
|---|---|---|
| V-01 | 91-byte vault AAD layout; resolves D-07 | Approved 2026-12-03 |
| V-02 | 116-byte backup AAD layout | Approved 2026-12-03 |
| V-03 | Strict JSON vault and backup envelope encodings | Approved 2026-12-03 |
| V-04 | Vault content schema with bounded in-vault profile history | Approved 2026-12-03 |
| V-05 | Atomic write sequence and `.bak` retention | Approved 2026-12-03 |
| V-06 | Best-effort rollback marker behavior | Approved 2026-12-03 |
| V-07 | XDG default storage locations | Approved 2026-12-03 |
| V-08 | Restore semantics with generation bump and full replacement | Approved 2026-12-03 |
| V-09 | `keyfile_id = SHA-256(exact 144 keyfile bytes)` | Approved 2026-12-03 |

## 20. Constitution Compliance Check

| Constitutional requirement | How this design addresses it |
|---|---|
| Two secrets mandatory (Principle II) | `IKM = K_pw \|\| K_kf`; neither secret alone derives keys |
| Explicit verification | Embedded verification tag with standalone validation |
| Deterministic reproducibility (Principle III) | Pure inputs, fixed encoding, versioned algorithm, committed vectors |
| Versioned formats and KDF | Version registry, stored parameters, fail-closed readers |
| Local-first (Principle IV) | No network dependency in any operation |
| No invented cryptography (Security Requirements, Coding Standards) | Established libraries only; no custom primitives |
| Domain separation (Security Requirements) | Unique labels and independent subkeys |
| Unbiased character selection | Rejection sampling with documented bounds |
| AEAD vault | AES-256-GCM, unique 96-bit nonce, tag verified first |
| No secret persistence | Passphrase, key material use, and passwords remain transient |
| Memory limitations | Section 16 states limits without overclaiming |
| Clipboard limitations | Section 16.2 states limits and best-effort clearing |
| Threat model before implementation (Principle V) | Companion [threat model](threat-model.md) |
| Test vectors before implementation (Principle VI) | Section 17 defines structure and review |

## 21. References

- [MasterKey Constitution](../.specify/memory/constitution.md)
- [PROJECT_SPEC.md](../PROJECT_SPEC.md)
- [Feature 001 specification](../specs/001-two-secret-password-generation/spec.md)
- [Threat model](threat-model.md)
- RFC 9106, Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work
  Applications
- RFC 5869, HMAC-based Extract-and-Expand Key Derivation Function (HKDF)
- RFC 2104, HMAC: Keyed-Hashing for Message Authentication
- NIST SP 800-38D, Galois/Counter Mode (GCM) and GMAC
- FIPS 180-4, Secure Hash Standard
- Unicode Standard Annex #15, Unicode Normalization Forms
- `argon2-cffi` documentation, including the low-memory parameter profile and
  `hash_secret_raw`
- `cryptography` documentation for HKDF and AESGCM

## 22. Change Control

Changes to this document require project-owner review. Changes that affect derivation,
formats, labels, parameters, or test vectors require an algorithm-version decision and new
vectors. This document MUST remain consistent with the constitution and the approved
Feature 001 specification. It does not authorize implementation.
