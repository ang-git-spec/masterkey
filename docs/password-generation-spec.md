# MasterKey Deterministic Password Generation and Policy Specification

**Status**: Draft for Phase 2 review. This document specifies behavior; it does not
authorize implementation.

**Version**: 0.1.1
**Created**: 2026-12-03
**Last updated**: 2026-12-03
**Owner**: MasterKey project owner
**Author**: OpenCode
**Review status**: Project-owner review completed and approved 2026-12-03. Implementation
still requires an approved plan and task list.

## 1. Purpose and Scope

This document is the detailed specification for deterministic password generation and
policy enforcement in MasterKey version 1.0. It expands Sections 10, 11, and 12 of the
[cryptographic architecture](cryptographic-architecture.md) into implementable rules and
adds enforcement, error, and verification detail.

It is subordinate to, in order:

1. [MasterKey Constitution](../.specify/memory/constitution.md)
2. [PROJECT_SPEC.md](../PROJECT_SPEC.md)
3. [Feature 001 specification](../specs/001-two-secret-password-generation/spec.md)
4. [Cryptographic architecture](cryptographic-architecture.md)
5. [Threat model](threat-model.md)

Where this document and a higher-authority document disagree, the higher-authority
document wins. Derivation rules in this document MUST match the cryptographic architecture
exactly; they are restated for completeness, not redefined.

### 1.1 Normative language

`MUST`, `MUST NOT`, `SHOULD`, `SHOULD NOT`, and `MAY` are used as in RFC 2119.

### 1.2 What this document does not define

- The keyfile binary format and verification tag (see architecture Sections 7 and 15).
- The encrypted vault, backup, and migration formats (see
  [vault-and-backup-spec.md](vault-and-backup-spec.md)).
- User-interface layout, clipboard handling, or session-lock mechanics.
- Profile-management screens beyond the derivation-relevant behavior specified here.
- Packaging, installation, or release process.

Feature 001 generation MUST work without the encrypted vault. The vault stores profiles as
a convenience; it is not a derivation input and its absence MUST NOT prevent generation
when the passphrase, keyfile, service, account, and policy are known.

### 1.3 Authoritative derivation rules

The following are fixed by the architecture and are not open for reinterpretation here:

| Rule | Architecture reference |
|---|---|
| `K_gen` derivation and label | Sections 5 and 9 |
| Identifier canonicalization `idnorm-v1` | Section 10 |
| Generation context and keystream `pwdgen-v1` | Section 11 |
| Policy model and encoding `policy-encode-v1` | Section 12 |
| Approved generation distribution (D-05) | Sections 11.5 and 19.2 |
| Approved symbol set (D-06) | Section 12.2 |

## 2. Definitions and Conventions

| Term | Meaning |
|---|---|
| Generation request | The transient tuple of `K_gen`, algorithm version, canonical service, canonical account, and canonical policy submitted to the generator |
| Canonical identifier | The UTF-8 byte string produced by `idnorm-v1` for a service or account |
| Policy | The semantic password rules: length, enabled categories, exclusions, and per-category minimums |
| Canonical policy | The `policy-encode-v1` byte encoding of a policy |
| Allowed set | The characters of a category after removing excluded characters |
| Slot | One output position, tagged with a category or `any`, before the shuffle |
| Keystream word | One 32-bit big-endian value consumed from the `pwdgen-v1` HMAC stream |
| Rejection | Discarding a keystream word because it falls outside the unbiased range |
| Derivation-relevant change | Any change that alters canonical service bytes, canonical account bytes, canonical policy bytes, or algorithm version |
| Profile version | A monotonically increasing integer identifying a derivation-relevant profile revision |

Conventions:

- Multi-byte integers are unsigned big-endian: `u8`, `u16be`, `u32be`, `u64be`.
- `LP(x) = u32be(len(x)) || x`, where the length counts bytes.
- Hexadecimal is lowercase and unprefixed; binary values are shown as hex in vectors.
- A Unicode code point is a scalar value in `U+0000`-`U+10FFFF`, excluding surrogates.
- All v1 character categories are ASCII, so a generated password's character count equals
  its byte count.
- No time, locale, filesystem state, environment variable, or randomness is consulted
  during generation.

## 3. Preconditions and Inputs

### 3.1 Inputs

| Input | Source | Notes |
|---|---|---|
| `K_gen` | HKDF-SHA-256 with label `MasterKey/v1/password-generation` | 32 bytes; derived only after two-secret verification |
| `algorithm_version` | Profile | `1` for `pwdgen-v1`; unsupported values fail closed |
| Canonical service bytes | `idnorm-v1` applied to the service identifier | 1-256 input code points |
| Canonical account bytes | `idnorm-v1` applied to the account identifier | 1-320 input code points |
| Canonical policy bytes | `policy-encode-v1` | At most 1033 bytes |
| Symbol set | `symbol_set_id = 1` | 28 ASCII characters, Section 5.2 |

### 3.2 Required preconditions

Generation MUST NOT begin unless all of the following hold:

1. The keyfile passes structural, integrity, and verification checks defined in
   architecture Section 7.5.
2. The supplied passphrase matches the keyfile verification tag.
3. The profile's `algorithm_version` is supported by this release.
4. The service and account identifiers are valid under Section 4.
5. The policy is valid under Section 5.3.
6. No required input is missing, empty, or over its documented limit.

### 3.3 Validation order

Validation MUST fail closed in this order, stopping at the first failure:

1. Keyfile structure and version.
2. Keyfile integrity tag.
3. Passphrase validation and verification tag.
4. Algorithm version support.
5. Identifier validation and canonicalization.
6. Policy validation and canonical encoding.
7. Stream generation and password construction.

Policy and identifier validation MAY run earlier for responsive user feedback, but no
password may be produced until every step passes.

## 4. Identifier Canonicalization (`idnorm-v1`)

### 4.1 Procedure

Service and account identifiers use the identical procedure:

1. Trim leading and trailing characters whose Unicode property is `White_Space`.
2. Apply Unicode NFKC normalization.
3. Apply Unicode full case folding (`str.casefold()` semantics).
4. Apply Unicode NFC normalization.
5. Encode as UTF-8 without a terminator.

The order is normative. Changing it changes every derived password and requires a new
`idnorm` version and a new algorithm version.

### 4.2 Validation and limits

- Reject an identifier that is empty after trimming.
- Reject any identifier containing a Unicode C0 control (`U+0000`-`U+001F`) or C1 control
  (`U+0080`-`U+009F`).
- Limit service identifiers to 1-256 Unicode code points after trimming and before
  normalization.
- Limit account identifiers to 1-320 Unicode code points after trimming and before
  normalization.
- As a defensive bound, reject canonical UTF-8 output larger than 4096 bytes per
  identifier. Case folding can expand input (for example `ß` to `ss`), so the bound is
  checked after encoding. With the code-point limits above, the bound is never reached in
  v1; it exists so an implementation cannot allocate without limit.
- Internal whitespace is preserved exactly. Runs are not collapsed, because collapsing
  could merge distinct identifiers.
- The service and account fields are separate. The same text in different fields is not
  interchangeable.

### 4.3 Consequences that MUST be documented to users

- Case-insensitive comparison is intentional (Feature 001 FR-018). Identifiers that differ
  only by case or surrounding whitespace produce the same password.
- Full case folding can merge distinct strings, for example German `ß` with `ss`.
- NFKC can merge compatibility characters, for example full-width Latin letters with ASCII.
- Unicode tables change between releases. Supported Python versions MUST be pinned and
  tested so canonicalization is stable; if a runtime change alters any input's canonical
  form, a new `idnorm` version MUST be created. The approved runtime is CPython 3.12 with
  Unicode 15.0.0 tables; a runtime whose `unicodedata.unidata_version` differs MUST be
  refused before canonicalization.
- Homoglyphs and confusables are not detected in v1. Visually similar identifiers may be
  distinct or may collide. This is a documented usability and phishing risk (threat T-17),
  not a cryptographic break.

### 4.4 Illustrative canonicalization cases

These examples document intent; committed vectors under Section 10 are authoritative.

| Input | Canonical result (conceptual) | Reason |
|---|---|---|
| `" Example Mail "` | `"example mail"` | Surrounding whitespace trimmed |
| `"EXAMPLE MAIL"` | `"example mail"` | Full case folding |
| `"Example  Mail"` | `"example  mail"` | Internal whitespace preserved |
| `"Straße"` | `"strasse"` | Case folding expands `ß` |
| `"İstanbul"` | `"i̇stanbul"` | Case folding yields `i` plus combining dot |
| `"Kelvin"` | `"kelvin"` | NFKC maps Kelvin sign to `K` |
| `"ＡＢＣ"` | `"abc"` | NFKC maps full-width forms, then case folding |
| `"\u00A0Example\u00A0"` | `"example"` | Non-breaking space is `White_Space` |

## 5. Password Policy Model (`policy-encode-v1`)

### 5.1 Semantic fields

| Field | Type | Range / default | Notes |
|---|---|---|---|
| `length` | integer | 8-128, default 16 | Total number of output characters |
| `upper` | boolean | default true | Enable `A-Z` |
| `lower` | boolean | default true | Enable `a-z` |
| `digits` | boolean | default true | Enable `0-9` |
| `symbols` | boolean | default true | Enable the v1 symbol set |
| `min_upper` | integer | 0-128, default 1 | Required uppercase count |
| `min_lower` | integer | 0-128, default 1 | Required lowercase count |
| `min_digits` | integer | 0-128, default 1 | Required digit count |
| `min_symbols` | integer | 0-128, default 1 | Required symbol count |
| `excluded` | set of code points | at most 256, default empty | Characters that must never appear |
| `symbol_set_id` | integer | `1` | Identifies the approved 28-character set |

A disabled category MUST have a minimum of 0. A non-zero minimum for a disabled category is
an error, not a value to ignore.

### 5.2 Character sets

| Category | v1 set | Size |
|---|---|---|
| Uppercase | `ABCDEFGHIJKLMNOPQRSTUVWXYZ` | 26 |
| Lowercase | `abcdefghijklmnopqrstuvwxyz` | 26 |
| Digits | `0123456789` | 10 |
| Symbols | `!#$%&()*+,-./:;<=>?@[]^_{|}~` | 28 |
| Union (all enabled) | The four sets above | 90 |

The symbol set is the approved D-06 constant. It excludes quotes, backslash, backtick, and
space. Changing it requires a new algorithm version and new vectors.

### 5.3 Validation rules

A policy is valid only if every rule below holds. Implementations MUST evaluate all rules
that can be checked without generating output and MUST report the first failure in the
order listed.

1. `length` is an integer in `[8, 128]`.
2. At least one category is enabled.
3. Every minimum is an integer greater than or equal to 0.
4. Every disabled category has a minimum of exactly 0.
5. `min_upper + min_lower + min_digits + min_symbols <= length`.
6. Every excluded item is exactly one Unicode scalar value; surrogates, C0 controls, C1
   controls, and NUL are rejected. At most 256 distinct exclusions are accepted.
7. For each enabled category, the allowed set (category set minus exclusions) is non-empty.
8. For each enabled category, its minimum is less than or equal to the size of its allowed
   set.
9. The union of all enabled allowed sets is non-empty (implied by rules 2 and 7).

Notes:

- Exclusions are deduplicated and sorted by code point for encoding.
- Exclusions that do not belong to any enabled category are accepted but dropped from the
  canonical encoding, because they cannot affect output. If a category is later enabled,
  a previously inactive exclusion becomes effective; that change is derivation-relevant.
- A policy that excludes every character of an enabled category is invalid under rule 7.
- No clamping, defaulting, or silent repair is permitted. An invalid policy produces no
  password (FR-029, FR-033).

### 5.4 Canonical encoding

```
policy_canonical =
    u8   length
 || u8   category_flags
 || u8   min_upper
 || u8   min_lower
 || u8   min_digits
 || u8   min_symbols
 || u8   symbol_set_id
 || u16be exclusion_count
 || u32be excluded_codepoint[0 .. exclusion_count-1]
```

| Field | Size | Value |
|---|---|---|
| `length` | 1 | `8`-`128` |
| `category_flags` | 1 | Bit 0 uppercase, bit 1 lowercase, bit 2 digits, bit 3 symbols; bits 4-7 zero |
| `min_*` | 4 x 1 | Each `0`-`128`; zero for disabled categories |
| `symbol_set_id` | 1 | `1` |
| `exclusion_count` | 2 | `0`-`256` |
| `excluded_codepoint[]` | 4 each | Ascending, unique, effective only |

The encoding is `9 + 4 * exclusion_count` bytes: at most 1033 bytes. Only this encoding is
used in the generation context. Display order, duplicate exclusions, and exclusions outside
enabled categories do not affect it.

### 5.5 Derivation relevance and profile versioning

- A change to `length`, any category flag, any minimum, any effective exclusion, or
  `symbol_set_id` changes the canonical bytes and therefore the password.
- A change to identifier text that leaves the canonical bytes unchanged does not change the
  password.
- Every derivation-relevant change MUST warn the user, require explicit confirmation, and
  increment `profile_version` (FR-021, FR-022).
- A profile stores semantic fields, not canonical bytes. Canonicalization is applied at
  generation time so stored profiles remain readable if display formatting changes.
- The application SHOULD detect duplicate service/account pairs by comparing canonical
  identifiers, not display text.

### 5.6 Defaults and templates

The default policy is length 16, all four categories enabled, minimum 1 per category, no
exclusions. Templates are named presets of the same semantic fields; they have no hidden
derivation semantics. Applying a template is a policy change subject to Section 5.5.

## 6. Generation Algorithm (`pwdgen-v1`)

### 6.1 Context message

```
ctx = LP(service_canonical)
   || LP(account_canonical)
   || LP(policy_canonical)
   || u16be(algorithm_version)
```

`LP(x) = u32be(len(x)) || x`. The context is byte-exact and contains no separators other
than the length prefixes.

### 6.2 Keystream

For phase `0x01` (fill) or `0x02` (shuffle), counter `i >= 0`:

```
block(phase, i) = HMAC-SHA-256(
    K_gen,
    "MasterKey/v1/password-stream" || phase || ctx || u64be(i)
)
```

Each block is 32 bytes, interpreted as eight `u32be` words in order. Within a phase, blocks
are consumed in increasing `i` starting at 0. Each phase starts its own block sequence at
`i = 0`; the shuffle phase does not continue the fill phase's block index or word offset.

### 6.3 Unbiased index selection

To choose a uniform index in `[0, n)` for `n >= 1`:

1. Read the next keystream word `x` as `u32be`.
2. Compute `limit = 2^32 - (2^32 mod n)`.
3. If `x >= limit`, discard `x` and repeat from step 1.
4. Return `x mod n`.

Rejection removes modulo bias. For all v1 set sizes (`n <= 90`), the acceptance probability
is greater than 0.9999999, and the expected number of draws is below 1.0000001. The loop
has no practical upper bound; termination is probabilistic with probability 1. An
implementation MUST NOT use `x mod n` without the rejection bound and MUST NOT substitute
division, floating point, or a different word size.

| `n` | `2^32 mod n` | `limit` | Acceptance |
|---|---|---|---|
| 10 | 6 | 4294967290 | 0.9999999986 |
| 26 | 22 | 4294967274 | 0.9999999949 |
| 28 | 4 | 4294967292 | 0.9999999991 |
| 62 | 4 | 4294967292 | 0.9999999991 |
| 90 | 76 | 4294967220 | 0.9999999823 |
| 128 | 0 | 4294967296 | 1.0 |

### 6.4 Slot construction and filling

1. Build the allowed set for each enabled category by removing excluded characters.
2. Create a slot list in this exact order:
   - `min_upper` slots tagged `upper`, if enabled;
   - `min_lower` slots tagged `lower`, if enabled;
   - `min_digits` slots tagged `digits`, if enabled;
   - `min_symbols` slots tagged `symbols`, if enabled;
   - `length - sum(minima)` slots tagged `any`.
3. Fill category slots in slot order. Each selection uses Section 6.3 with `n` equal to the
   size of that category's allowed set, and the chosen character is the element at that
   index in the allowed set sorted by Unicode code point ascending.
4. Fill `any` slots in slot order. Each selection uses Section 6.3 with `n` equal to the
   size of the union of enabled allowed sets, deduplicated and sorted by code point
   ascending.
5. No other slot order, category order, or set order is permitted.

### 6.5 Shuffle

Shuffle the filled slot array in place with Fisher-Yates:

```
for i from length - 1 down to 1:
    j = uniform_index(i + 1)   # Section 6.3, consuming shuffle-phase words
    swap positions i and j
```

The shuffle consumes the phase `0x02` stream. It preserves the multiset of characters, so
category minimums survive.

### 6.6 Output

Encode the shuffled characters as an ASCII string of exactly `length` characters. The
result is the generated password. It is returned to the caller and MUST NOT be persisted,
logged, or cached.

### 6.7 Determinism requirements

- The result MUST be a pure function of `K_gen`, algorithm version, canonical service,
  canonical account, and canonical policy.
- Implementations MUST NOT use locale-dependent case conversion, platform-dependent
  character ordering, time, randomness, environment variables, or filesystem state.
- The same inputs on a compatible implementation MUST produce byte-identical output
  (FR-016, SC-001, SC-012).
- Changing any derivation-relevant input MUST change the output except with cryptographically
  negligible probability (FR-017).

### 6.8 Illustrative walkthrough (not a test vector)

This schematic shows the mechanics with a reduced alphabet. It is illustrative only and
MUST NOT be used as a vector.

Suppose `length = 4`, uppercase and lowercase enabled, `min_upper = 1`, `min_lower = 1`, no
exclusions. Slots are `[upper, lower, any, any]`. Suppose the fill stream yields words
`x0 = 5` and `x1 = 7`:

- `n = 26`, `limit = 4294967274`; both words are below the limit, so indices are `5` and
  `7`.
- Uppercase set index 5 is `F`; lowercase set index 7 is `h`.
- The `any` set has 52 characters; two more words select positions 3 and 20, giving `D`
  and `U`.
- Pre-shuffle slots are `F h D U`. The shuffle stream selects `j` values; with
  `j = 1, 0, 0` the swaps produce `U D F h`.

The real algorithm uses the exact context, HMAC stream, and rejection rules above.

## 7. Policy Enforcement and Guarantees

### 7.1 Compliance guarantee

For every valid policy and every generation, the output satisfies all of the following:

| Property | Why it holds |
|---|---|
| Length | Exactly `length` slots are created and none are added or removed |
| Enabled categories only | Every selection draws from an enabled category's allowed set or their union |
| Exclusions absent | Excluded characters are removed from every allowed set and from the union |
| Minimum counts | Category slots are filled from their category before the shuffle, and the shuffle preserves the multiset |
| No modulo bias | Rejection sampling bounds every index decision; the shuffle uses the same sampler |

The guarantee is structural. Statistical tests supplement it but do not replace it.

### 7.2 Enforcement points

| Point | Required behavior |
|---|---|
| Policy editor | Validate on every change; show actionable errors; block save while invalid |
| Profile save | Validate; detect derivation-relevant change; warn and require confirmation; increment `profile_version`; snapshot history |
| Generation | Re-validate the stored policy and identifiers; refuse on any failure; never trust previously validated state |
| Import (future) | Apply the strict schema and re-validate every profile; reject unknown versions |
| Vault load | Validate the content schema; treat invalid policies as unusable, not as defaults |

### 7.3 Profile versioning

- `profile_version` starts at 1 and increments by 1 on every derivation-relevant change.
- Before applying a change, the application MUST snapshot the prior semantic state into
  bounded history.
- Changing `algorithm_version` is derivation-relevant and MUST be presented as a
  password-changing event.
- Changing only display text that leaves canonical identifiers unchanged is not
  derivation-relevant.
- Historical snapshots MUST retain the service, account, policy, algorithm version, and
  timestamp needed to reproduce the old result.

### 7.4 Regeneration and vault independence

- Regeneration uses the same five derivation inputs and the same algorithm version.
- The application MUST NOT cache or store generated passwords to make regeneration easier.
- If the vault is missing or unreadable, generation MUST still be possible when the inputs
  are known; the vault is not an authentication factor.
- An unsupported algorithm version MUST produce a clear refusal, never a fallback to
  another version (FR-020).

## 8. Entropy Estimate and Warnings

### 8.1 Formula

For display only, estimate entropy before the shuffle as:

```
E = sum over slots of log2(size of the set used for that slot)
```

Category slots use their category's allowed-set size; `any` slots use the union size. The
shuffle contributes no additional entropy beyond the stream. Exclusions reduce set sizes
and therefore the estimate.

The estimate:

- MUST be labeled approximate;
- MUST NOT be presented as a security guarantee;
- MUST ignore the 256-bit ceiling of the underlying key;
- MUST be recomputed from the effective allowed sets, not from nominal category sizes.

### 8.2 Warning threshold

Policies estimated below 60 bits SHOULD trigger a non-blocking warning. The warning MUST NOT
prevent generation.

| Example policy | Approximate estimate |
|---|---|
| Length 8, digits only | 26.6 bits |
| Length 12, lowercase only | 56.4 bits |
| Length 16, all categories, minimum 0 | 103.9 bits |
| Length 16, all categories, minimum 1 each | 95.4 bits |
| Length 8, all categories, minimum 0 | 51.9 bits |

## 9. Error Handling

### 9.1 Error codes

| Code | Condition | User-facing message |
|---|---|---|
| `ID_EMPTY` | Identifier empty after trimming | "Enter a service and account name." |
| `ID_TOO_LONG` | Identifier exceeds its code-point limit | "This name is too long." |
| `ID_CONTROL` | Identifier contains a control character | "Remove control characters from the name." |
| `POLICY_LENGTH` | Length outside 8-128 | "Choose a length between 8 and 128." |
| `POLICY_NO_CATEGORY` | No category enabled | "Enable at least one character type." |
| `POLICY_MIN_NEGATIVE` | Negative minimum | "Minimum counts cannot be negative." |
| `POLICY_DISABLED_MIN` | Non-zero minimum for a disabled category | "Set the minimum to zero or enable the character type." |
| `POLICY_MIN_SUM` | Minimums exceed length | "The minimum counts do not fit in the chosen length." |
| `POLICY_MIN_AVAILABLE` | Minimum exceeds available characters | "Too many characters are excluded for this minimum." |
| `POLICY_EMPTY_CATEGORY` | Enabled category has no allowed characters | "Exclusions remove every character from an enabled type." |
| `POLICY_TOO_MANY_EXCLUSIONS` | More than 256 exclusions | "Too many excluded characters." |
| `POLICY_INVALID_CODEPOINT` | Invalid excluded character | "An excluded character is not supported." |
| `UNSUPPORTED_ALGORITHM` | Unknown algorithm version | "This password version is not supported by this release." |
| `AUTHENTICATION_FAILED` | Keyfile or passphrase verification failed | "Authentication failed. The passphrase or keyfile is incorrect." |
| `INTERNAL_STREAM_ERROR` | Impossible internal state | "The password could not be generated." |

### 9.2 Disclosure rules

- Error messages MUST NOT include the passphrase, key material, derived keys, generated
  passwords, or internal cryptographic state.
- `AUTHENTICATION_FAILED` MUST NOT distinguish a wrong passphrase from a wrong keyfile
  (FR-012).
- Identifier and policy errors may name the offending field and rule but MUST NOT echo
  secret values. Service and account identifiers are not secrets, but logging SHOULD record
  only error codes and counts, not full values.
- Errors MUST fail closed: no password is returned, displayed, copied, or logged.

## 10. Test Vectors and Verification

### 10.1 Vector schema

Committed vectors live under `tests/vectors/v1/` as UTF-8 JSON. This extends the structure
in architecture Section 17.1 with generation intermediates.

```json
{
  "vector_format_version": 1,
  "vector_id": "pwdgen/v1/example-002",
  "vector_kind": "password-generation",
  "description": "Fictitious identifiers and synthetic key material",
  "status": "draft",
  "algorithm_version": 1,
  "keyfile_format_version": 1,
  "canonicalization_version": "idnorm-v1",
  "policy_encoding_version": "policy-encode-v1",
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
    "ctx_hex": "<hex>",
    "k_gen_hex": "<64 hex characters>",
    "fill_words_hex": "<hex>",
    "shuffle_words_hex": "<hex>",
    "pre_shuffle": "<16 ASCII characters>",
    "password": "<16 ASCII characters>"
  },
  "notes": "Synthetic fixture; never use as a real credential."
}
```

### 10.2 Required vector categories

| Category | Validates |
|---|---|
| Canonicalization | Trim, NFKC, casefold, NFC, limits, and rejection cases |
| Policy encoding | Exact bytes for valid policies, including exclusions and flag combinations |
| Policy rejection | Every rule in Section 5.3, including boundary values |
| Keystream | HMAC block bytes and word order for fixed inputs |
| Rejection sampler | Boundary words `limit-1`, `limit`, `2^32-1`, and `n = 1` |
| Fill | Category order, allowed-set ordering, and `any` union |
| Shuffle | Fisher-Yates order and word consumption |
| End-to-end | Complete password for fixed inputs |
| Versioning | Refusal of unsupported algorithm and encoding versions |
| Statistical | Bias checks under Section 10.4 |

### 10.3 Property-based tests

- For any valid policy, 10,000 generated passwords all satisfy Section 7.1.
- Identical inputs produce identical output across repeated calls, processes, and
  installations.
- Changing exactly one of service, account, policy byte, or algorithm version changes the
  output.
- Reordering exclusions, duplicating exclusions, or adding an exclusion outside enabled
  categories does not change the output.
- Any excluded character never appears in the output.
- Output contains only characters from enabled allowed sets.
- Output length equals `length` in code points and bytes.

### 10.4 Statistical tests

- Test the rejection sampler against a synthetic deterministic stream for `n` values
  including 1, 2, 10, 26, 28, 52, 62, 90, and 128.
- Test per-position and per-category marginals against the construction in Section 6.4,
  not against a uniform-string model.
- Use a documented sample size of at least 1,000,000 per applicable cell and a chi-square
  test at `alpha = 0.001`.
- A statistical failure is a release blocker until explained and resolved.

### 10.5 Provenance and review

Vectors MUST be generated by an independent reference implementation, reviewed by a second
person, committed before the implementation they validate, and must use only fictitious
identifiers, synthetic key material, and synthetic passphrases (D-10).

## 11. Versioning and Compatibility

- The generation algorithm version is carried in the profile and in `ctx`.
- The canonicalization, policy encoding, and generation versions are independent
  identifiers, but a derivation-affecting change to any of them requires a new
  `algorithm_version`.
- Readers MUST reject unknown versions; they MUST NOT guess, clamp, or substitute defaults.
- Historical vectors MUST be retained so every supported version remains reproducible.
- Profile changes that alter derivation MUST be explicit, warned, confirmed, and versioned.
- Cross-version regeneration is not automatic. A user opening an older supported version
  MUST receive explicit behavior, never a silent password change.

## 12. Security Considerations and Limitations

- `K_gen` depends on both secrets. An attacker with the keyfile can guess passphrases
  offline against the verification record (threat T-02, T-04); generation inherits that
  risk.
- Determinism means compromise of the passphrase, keyfile, service, account, and policy
  reveals the password for that profile. MasterKey cannot revoke a deterministic password.
- Generated passwords are never stored, so losing the inputs loses the password (T-24).
- The construction is not uniform over all policy-compliant strings (D-05). It guarantees
  per-slot uniformity and minimum counts; this is a documented trade-off, not a defect.
- Case folding and NFKC can merge identifiers (T-17). Confusables are not detected in v1.
- Weak policies produce weak passwords even when the generator is unbiased (T-20). The
  entropy estimate is advisory.
- Python memory, swap, core dumps, clipboard, and host compromise are outside the
  protection boundary (architecture Section 16; threats T-06, T-07, T-08, T-14).
- MasterKey makes no claim of constant-time execution beyond constant-time tag comparison.

## 13. Requirements Traceability

| Requirement | Where addressed |
|---|---|
| FR-015 generation inputs | Sections 3.1, 6.1 |
| FR-016 determinism | Sections 6.7, 10.3 |
| FR-017 input sensitivity | Sections 6.7, 10.3 |
| FR-018 identifier normalization | Section 4 |
| FR-019 algorithm association | Sections 5.1, 11 |
| FR-020 unsupported version refusal | Sections 3.3, 7.4, 11 |
| FR-021 change warning and confirmation | Sections 5.5, 7.3 |
| FR-022 new profile version | Sections 5.5, 7.3 |
| FR-023 explicit reveal | Out of scope here; UI requirement |
| FR-024 transient passwords | Sections 6.6, 7.4 |
| FR-025 length range | Sections 5.1, 5.3 |
| FR-026 category toggles | Sections 5.1, 5.3 |
| FR-027 exclusions | Sections 5.3, 6.4, 7.1 |
| FR-028 per-category minimums | Sections 5.1, 6.4, 7.1 |
| FR-029 invalid policy rejection | Sections 5.3, 9 |
| FR-030 policy satisfaction | Section 7.1 |
| FR-031 unbiased selection | Sections 6.3, 6.5, 10.4 |
| FR-032 default symbol set | Section 5.2 |
| FR-033 reject before generation | Sections 3.3, 5.3 |
| FR-036 actionable messages | Section 9 |
| FR-037 documented constants | Sections 5.2, 11 |
| FR-038 independent reproducibility | Sections 6, 10 |
| SC-001, SC-002, SC-008, SC-011, SC-012 | Sections 7.1, 10.3, 10.4 |

## 14. Constitution Compliance Check

| Constitutional requirement | How this specification addresses it |
|---|---|
| Deterministic generation (Principle III) | Pure function of explicit inputs; versioned context; no ambient state |
| Minimum and maximum counts | Category minimums enforced structurally; maximum implied by length and exclusions |
| No modulo bias | Rejection sampling with documented bounds and tests |
| Versioned algorithms | Algorithm, canonicalization, and policy encoding versions; fail closed |
| Test-first correctness (Principle VI) | Vector schema, categories, property tests, statistical thresholds |
| No invented cryptography | Uses only the approved HMAC-SHA-256 stream and HKDF-derived key |
| No secret persistence | Passwords transient; no caching or logging |
| Local-first | No network dependency at any step |
| Honest limitations | Distribution, identifier, and entropy limits stated explicitly |
| Specification before implementation (Principle V) | This document plus architecture and threat model precede code |

## 15. References

- [MasterKey Constitution](../.specify/memory/constitution.md)
- [PROJECT_SPEC.md](../PROJECT_SPEC.md)
- [Feature 001 specification](../specs/001-two-secret-password-generation/spec.md)
- [Cryptographic architecture](cryptographic-architecture.md)
- [Threat model](threat-model.md)
- RFC 2104, HMAC: Keyed-Hashing for Message Authentication
- RFC 5869, HKDF
- Unicode Standard Annex #15, Normalization Forms
- Unicode Standard Annex #31, Identifier and Pattern Syntax
- Unicode Technical Standard #39, Unicode Security Mechanisms
- NIST SP 800-63B, Digital Identity Guidelines (password policy context)

## 16. Change Control

Changes to canonicalization, policy encoding, slot construction, keystream use, or shuffle
require a new algorithm version, new test vectors, and project-owner approval. Changes that
only clarify wording require review but no version bump. This document does not authorize
implementation.
