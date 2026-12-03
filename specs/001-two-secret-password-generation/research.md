# Research: Two-Secret Password Generation

**Feature**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)
**Created**: 2026-12-03
**Status**: Resolved; no `NEEDS CLARIFICATION` items remain.

This document records the technical decisions needed to execute the plan. Cryptographic
rules are taken from the approved
[cryptographic architecture](../../docs/cryptographic-architecture.md) and
[password generation specification](../../docs/password-generation-spec.md); they are not
reopened here.

## R-01 — Python runtime

- **Decision**: Support CPython 3.12.x only for version 1.0. Pin the interpreter minor
  version in `pyproject.toml` (`requires-python = ">=3.12,<3.13"`). Record the approved
  Unicode table version as `UNICODE_VERSION = "15.0.0"` in `src/masterkey/constants.py`.
  `src/masterkey/identity/canonicalize.py` MUST compare
  `unicodedata.unidata_version` with `UNICODE_VERSION` and raise
  `UnsupportedVersionError` on any mismatch. CI records the exact 3.12 patch used and runs
  the committed canonicalization vectors.
- **Rationale**: `idnorm-v1` depends on the Unicode tables used by `unicodedata` and
  `str.casefold()`. Supporting multiple Python minors would require proving identical
  canonicalization across different Unicode versions. A fail-closed version check turns
  silent Unicode-table drift into a clear refusal, satisfying decision D-04 and Principle
  III.
- **Alternatives considered**:
  - Python 3.11–3.13 range: rejected because Unicode table drift could silently change
    canonical bytes and therefore every password.
  - Python 3.13 only: rejected because Ubuntu 24.04 ships 3.12 and the target platform is
    the primary deployment.
  - Exact patch pin without a runtime check: rejected because a rebuilt or patched runtime
    could still ship different tables; the check is the authoritative gate.

## R-02 — Argon2id library and call shape

- **Decision**: Use `argon2-cffi` and its low-level `hash_secret_raw` with
  `type=Type.ID`, `version=19`, 16-byte salt, 32-byte output, and parameters validated
  against architecture Section 8.3.
- **Rationale**: The library is established, actively maintained, and exposes the exact
  parameters the architecture requires. High-level `PasswordHasher` encodes its own format
  and is unsuitable for a custom keyfile.
- **Alternatives considered**:
  - `passlib`: rejected as an extra abstraction and maintenance risk.
  - `hashlib.scrypt`: rejected because the approved primitive is Argon2id.
  - Implementing Argon2id: prohibited by the constitution.

## R-03 — HKDF, HMAC, and constant-time comparison

- **Decision**: Use `cryptography`'s `HKDF` with SHA-256 for all key derivation. Use the
  standard library `hmac` and `hashlib.sha256` for HMAC-SHA-256 streams and tags. Compare
  tags with `hmac.compare_digest`.
- **Rationale**: HKDF is available in the approved `cryptography` dependency; HMAC is a
  thin, well-reviewed standard-library primitive. Using `hmac.compare_digest` avoids
  timing leaks from `==`.
- **Alternatives considered**:
  - `cryptography` HMAC for everything: acceptable but adds no benefit over the standard
    library and makes streaming code less direct.
  - Manual tag comparison: prohibited.

## R-04 — Keyfile persistence and atomicity

- **Decision**: Read keyfiles with a bounded read that rejects any size other than 144
  bytes for v1. Write keyfiles with an exclusive temporary file in the destination
  directory, `0600` mode, flush plus `fsync`, then `os.replace`, then `fsync` the directory.
  Re-read and verify before reporting success.
- **Rationale**: Matches architecture Sections 7.2 and 7.5 and the constitution's atomic
  persistence rule. A bounded read prevents unbounded allocation from a hostile file.
- **Alternatives considered**:
  - Write in place: rejected because a crash could destroy the only keyfile.
  - Write to `/tmp` then move: rejected because cross-filesystem moves are not atomic and
    may leave plaintext copies in a shared directory.

## R-05 — Unicode canonicalization implementation

- **Decision**: Implement `idnorm-v1` with an explicit `White_Space` code-point table
  pinned for the supported Python version, then `unicodedata.normalize("NFKC", ...)`,
  `str.casefold()`, `unicodedata.normalize("NFC", ...)`, and UTF-8 encoding.
- **Rationale**: Python's `str.strip()` uses `str.isspace()`, which includes code points
  outside the Unicode `White_Space` property (for example `U+001C`–`U+001F`). The
  architecture requires the `White_Space` property specifically, so an explicit table is
  safer and testable.
- **Alternatives considered**:
  - `str.strip()`: rejected because it can trim characters the specification says to keep
    or reject, changing canonical bytes.
  - Regex `\s`: rejected because Python's definition is broader than `White_Space`.
  - Third-party `regex` module: rejected as an unnecessary dependency.

The pinned table contains: `U+0009`–`U+000D`, `U+0020`, `U+0085`, `U+00A0`, `U+1680`,
`U+2000`–`U+200A`, `U+2028`, `U+2029`, `U+202F`, `U+205F`, and `U+3000`.

## R-06 — Generation stream and rejection sampling

- **Decision**: Implement the `pwdgen-v1` stream exactly as specified: HMAC-SHA-256 over
  `"MasterKey/v1/password-stream" || phase || ctx || u64be(i)`, 32-byte blocks consumed as
  eight `u32be` words, with `limit = 2^32 - (2^32 mod n)` and rejection of `x >= limit`.
- **Rationale**: This is the approved algorithm. The rejection bound removes modulo bias,
  and the 64-bit counter makes the stream effectively unbounded for length 128.
- **Alternatives considered**:
  - `x mod n` without rejection: prohibited by FR-031.
  - Floating-point scaling: rejected because it is not byte-exact or reproducible.
  - A different hash or word size: requires a new algorithm version and approval.

## R-07 — Policy encoding

- **Decision**: Encode policies as the fixed 9-byte header plus zero or more 4-byte
  excluded code points, exactly as `policy-encode-v1` specifies. Store semantic fields in
  profiles and encode at generation time.
- **Rationale**: The architecture makes the canonical bytes the only policy input to the
  generation context. Storing semantic fields keeps profiles readable and lets display
  formatting change without changing derivation.
- **Alternatives considered**:
  - JSON as the derivation input: rejected because formatting and key order would affect
    the password.
  - Hashing the policy object: rejected because it would hide encoding defects and make
    independent reproduction harder.

## R-08 — Test-vector provenance

- **Decision**: Generate vectors with a standalone reference implementation under
  `tests/vectors/tools/` that does not import `src/masterkey`. Review the generator and its
  output by a second person before committing vectors. Include a SHA-256 manifest.
- **Rationale**: Constitution Principle VI and decision D-10 require vectors that are
  independent of the implementation under test. A separate generator prevents a defective
  implementation from defining its own expected output.
- **Alternatives considered**:
  - Generate vectors with the production code: rejected as circular.
  - Import published third-party vectors only: insufficient for MasterKey-specific labels,
    keyfile layout, and policy encoding.

## R-09 — Dependency and lock-file strategy

- **Decision**: Declare runtime and development dependencies in `pyproject.toml`. Compile
  pinned, hash-checked lock files with `pip-tools` (`requirements.txt` and
  `requirements-dev.txt`). CI installs from the lock files.
- **Rationale**: The constitution requires declared, constrained, vulnerability-scanned
  dependencies. `pip-tools` is a small, established layer over standard packaging.
- **Alternatives considered**:
  - Unpinned `pip install`: rejected as non-reproducible.
  - Poetry or uv: rejected for version 1.0 because they add a second packaging model and
    toolchain without a requirement that justifies it.
  - Vendoring dependencies: rejected as a maintenance and security-update burden.

## R-10 — Linting, typing, and security analysis

- **Decision**: Ruff for formatting and linting, including the `S` (bandit-derived)
  security rules; mypy in strict mode for `src/masterkey`; `pip-audit` for dependency
  vulnerabilities; `detect-secrets` for secret patterns. All run in CI and must pass.
- **Rationale**: Satisfies the constitution's automated formatting, typing, static security
  analysis, dependency scanning, and secret scanning requirements with a small tool set.
- **Alternatives considered**:
  - Separate `black`, `isort`, `flake8`, and `bandit`: redundant with Ruff.
  - No static security analysis: violates the constitution.

## R-11 — Test strategy and coverage

- **Decision**: Use Pytest. Require at least 90% project line coverage and 100% branch
  coverage for `crypto/`, `policy/`, `keyfile/`, and `generation/`, with any exclusion
  documented. Use table-driven and seeded property-style tests rather than adding
  `hypothesis`.
- **Rationale**: The constitution sets the coverage gates. Seeded loops cover the required
  property checks without a new dependency; structural arguments remain primary.
- **Alternatives considered**:
  - `hypothesis`: useful but adds a dependency and nondeterministic shrinking; deferred
    until a concrete need is approved.
  - Coverage below the constitutional threshold: prohibited.

## R-12 — Error taxonomy and secret redaction

- **Decision**: Implement the typed errors from architecture Section 15.3:
  `KeyfileFormatError`, `KeyfileIntegrityError`, `AuthenticationError`, `PolicyError`,
  `UnsupportedVersionError`, plus `IdentifierError` and `StorageError`. Errors carry a
  stable code and a fixed user-facing message; they never carry secret values.
- **Rationale**: FR-012, FR-036, and SC-004 require generic authentication failures and
  actionable non-secret messages. Typed errors let the future GUI map failures without
  parsing strings.
- **Alternatives considered**:
  - One generic exception: rejected because policy and format errors need actionable
    messages.
  - Including field values in messages: prohibited by FR-009.

## R-13 — Profile handling in this feature

- **Decision**: `ServiceProfile` is an in-memory value object. This feature implements
  derivation-relevant change detection and `profile_version` increments, but no profile
  persistence, CRUD screens, history, import, or export.
- **Rationale**: Feature 001 assumptions defer profile CRUD and history. The vault
  specification later stores profiles, but the vault is out of scope here. Keeping profiles
  in memory preserves the core determinism contract without inventing storage.
- **Alternatives considered**:
  - Persist profiles as JSON now: rejected because it would pre-empt the approved vault
    design and create an unauthenticated profile store.
  - Skip profile versioning: rejected because FR-021 and FR-022 are in scope.

## R-14 — GUI and threading boundary

- **Decision**: This feature exposes a synchronous core API. The future GUI must run
  Argon2id and keyfile I/O off the UI thread. The core does not import PySide6 and does not
  create threads itself.
- **Rationale**: The constitution requires the cryptographic core to be independent of the
  GUI. Keeping the core synchronous makes it easy to test and lets the GUI choose its
  concurrency model.
- **Alternatives considered**:
  - Async core API: rejected as unnecessary complexity for a local, single-user library.
  - Qt signals in the core: prohibited by the layering rule.

## R-15 — Out-of-scope interfaces

- **Decision**: No CLI, GUI, vault, backup, clipboard, session-lock, or network interface is
  implemented in this feature. Validation uses Pytest and a documented Python API.
- **Rationale**: The feature specification explicitly excludes these capabilities. Adding
  them would violate scope discipline and the incremental approval gate.
- **Alternatives considered**:
  - A temporary CLI for manual testing: rejected because it would add an unapproved user
    interface; tests can call the core API directly.

## R-16 — Weak-passphrase warning

- **Decision**: Implement a non-blocking warning, never a rejection, when a passphrase that
  meets the 12–1024 code-point and 4096-byte bounds matches any of these heuristics:
  1. fewer than 16 code points;
  2. fewer than 6 distinct code points;
  3. a single code point repeated at least 8 times consecutively, or a repeated substring of
     length 1–4 covering at least 8 consecutive code points;
  4. the NFC, case-folded, `White_Space`-trimmed form matches an entry in the bundled list at
     `src/masterkey/data/weak_passphrases.txt`.
- **List handling**: The file is UTF-8, one NFC and case-folded entry per line, lowercase,
  sorted, and contains 256–10,000 entries. It is bundled with the application, loaded
  locally, and never fetched over a network. The matching transform is used only for the
  warning; it never changes the passphrase used for derivation. The list and the heuristic
  are versioned with the release and contain no personal data.
- **Result shape**: `PassphraseWarning(is_weak: bool, reasons: tuple[str, ...])`. Reasons are
  zero to four distinct codes from the closed set `SHORT`, `LOW_VARIETY`, `REPEATED_PATTERN`,
  and `COMMON_PHRASE`, emitted in that documented order. `is_weak` is true exactly when
  `reasons` is non-empty. The result never contains the passphrase.
- **Behavior**: A warning does not block `create_keyfile`, verification, or generation. A
  whitespace-only passphrase below 12 code points is rejected by the length rule; one that
  meets the bounds is accepted and warns.
- **Rationale**: FR-001 and SC-014 require a warning, not a composition rule or rejection.
  Structural heuristics catch obvious weakness without a network breach check; the bundled
  list catches common phrases that pass structural checks.
- **Alternatives considered**:
  - Reject weak passphrases: rejected because FR-001 requires warning-only behavior.
  - Query a breach corpus online: prohibited by the local-first and no-network rules.
  - Structural heuristics only: rejected because common phrases such as
    `correcthorsebatterystaple` can pass length and variety checks.
  - A large downloaded word list: rejected because it would add a network dependency and
    licensing burden.
