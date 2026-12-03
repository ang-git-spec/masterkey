# Implementation Plan: Two-Secret Password Generation

**Branch**: `001-two-secret-password-generation` (planned; Git branch is currently `main`) |
**Date**: 2026-12-03 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `/specs/001-two-secret-password-generation/spec.md`

**Supporting design documents**:

- [Cryptographic architecture](../../docs/cryptographic-architecture.md)
- [Threat model](../../docs/threat-model.md)
- [Password generation and policy specification](../../docs/password-generation-spec.md)
- [Vault, backup, and migration specification](../../docs/vault-and-backup-spec.md) (reference
  only; the vault is out of scope for this feature)

**Note**: This plan is a design artifact. It does not authorize application code. No
application code is written until this plan, the checklist, and the task list are approved.

## Summary

Deliver the deterministic cryptographic and policy core for MasterKey version 1.0: create
and validate a 144-byte `MKEYFILE` v1 keyfile, verify a master passphrase and keyfile pair
using the embedded verification record, canonicalize service and account identifiers with
`idnorm-v1`, validate and encode password policies with `policy-encode-v1`, and generate a
policy-compliant password with `pwdgen-v1`.

The feature is a Python library plus its test vectors. It has no graphical interface, no
vault, no backup, no profile persistence, and no network capability. The GUI, vault, backup,
and profile-management features are later phases and must consume this core through the
contract in [contracts/core-api.md](contracts/core-api.md).

## Technical Context

**Language/Version**: Python 3.12 (CPython 3.12.x) with Unicode 15.0.0 tables. Python 3.12
is the only supported runtime for v1.0 so that Unicode normalization and case-folding
tables stay fixed. The core records `UNICODE_VERSION = "15.0.0"`, compares it with
`unicodedata.unidata_version`, and refuses to operate on a mismatch. Other Python versions
are refused by packaging metadata until they are vector-tested. CI records the exact 3.12
patch used.

**Primary Dependencies**:

- `argon2-cffi` — Argon2id only, through the low-level `hash_secret_raw` function.
- `cryptography` — HKDF-SHA-256 only in this feature.
- Python standard library — `hmac`, `hashlib`, `secrets`, `unicodedata`, `os`, `pathlib`,
  `json`, `dataclasses`, `enum`, `typing`.

No PySide6 dependency in this feature. The core MUST NOT import any GUI module.

**Storage**: Local filesystem only. The keyfile is a fixed 144-byte binary file written
atomically with mode `0600`. No vault, database, profile file, password cache, or plaintext
temporary file is created by this feature.

**Testing**: Pytest with `pytest-cov`; property-style tests use deterministic loops and
seeded generators rather than an additional property-testing dependency. Static analysis:
Ruff (including `S` security rules), mypy in strict mode over `src/masterkey`, `pip-audit`
for dependencies, and `detect-secrets` for accidental secret patterns.

**Documentation**: Every exported public API — module-level function, class, method, and
public constant — MUST have a docstring stating its parameters, return values, raised
exceptions, and security-relevant preconditions, per the constitution's Coding Standards
(Interfaces). This covers the public surface in
[contracts/core-api.md](contracts/core-api.md) and is enforced by Ruff `pydocstyle` (`D`)
rules in CI and by a dedicated review task (T062). Docstrings MUST NOT contain secret values
or example real credentials.

**Target Platform**: Ubuntu 24.04 LTS, x86_64 and arm64; Debian-based packaging later.
Local, offline operation only.

**Project Type**: Single Python library (`src/` layout) with an independent test suite and
committed vectors. Desktop application integration is a later feature.

**Performance Goals**:

- Argon2id calibration target: approximately 0.5–1.0 seconds per derivation on the
  reference platform, within the approved parameter ranges.
- Password construction after `K_gen` is available: under 50 ms for the maximum length of
  128 characters.
- Keyfile structural validation and integrity check: under 50 ms before Argon2id.
- First-time setup plus first password: under 2 minutes in the scripted first-run validation
  on the reference platform (the SC-009 timing proxy). End-user usability testing is
  deferred to the desktop-interface feature.

**Constraints**:

- No network access, telemetry, hidden communication, or external authentication (FR-034,
  FR-035, SC-007).
- The master passphrase, raw keyfile bytes, derived keys, and generated passwords MUST NOT
  be logged, persisted, or included in exception messages (FR-008, FR-009, SC-006).
- Keyfile writes MUST be atomic and MUST use `0600`; containing directories SHOULD be
  `0700`.
- Tag comparisons MUST use a constant-time function.
- All failures MUST fail closed and MUST produce no password (FR-013).
- Python memory, swap, core dumps, and crash reporters cannot be fully controlled; this
  limitation MUST be documented, not hidden (architecture Section 16.1).
- No custom cryptographic primitive or hand-rolled protocol construction is permitted.
- The runtime MUST expose Unicode 15.0.0 tables; a mismatch fails closed with
  `UnsupportedVersionError` before any canonicalization or generation.

**Scale/Scope**:

- One local user per operating-system account, one active keyfile per setup.
- Four user stories: setup and generation (P1), policy compliance (P2), invalid-secret
  detection (P3), and cross-time/cross-installation reproduction (P3).
- No vault, backup, profile CRUD, profile history, import/export, clipboard management,
  session locking, or GUI in this feature.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

| Gate | Requirement | Status | Evidence |
|---|---|---|---|
| I. Security before convenience | Security properties documented; no unsupported claims | PASS | Threat model, cryptographic architecture, and generation/vault specifications are approved; limitations are explicit |
| II. Two-secret model | Passphrase plus ≥256-bit keyfile; dedicated versioned format; explicit verification | PASS | `MKEYFILE` v1 layout, embedded verification tag, 144-byte bounded read |
| III. Deterministic reproducibility | Same inputs and version produce identical output; versioned formats | PASS | `idnorm-v1`, `policy-encode-v1`, `pwdgen-v1`; committed vectors; algorithm version in context |
| IV. Local-first | Fully offline; no telemetry or hidden calls | PASS | No network dependency or capability in the design |
| V. Specification before implementation | Approved spec, plan, checklist, tasks; threat model and crypto design | PASS | Spec and clarifications approved; architecture and threat model approved; this plan, checklist, and tasks follow |
| VI. Verifiable correctness and test-first | Vectors before implementation; boundary, negative, statistical tests; coverage gates | PASS | Vector-first tasks; 90% project coverage; 100% branch coverage for crypto and policy |
| VII. Simplicity and minimal dependencies | Smallest design; established libraries only; no invention | PASS | Two runtime dependencies; stdlib HMAC; no framework; no custom primitives |
| VIII. Incremental, approval-gated development | One task at a time; no automatic commits | PASS | Task list is granular; no commit or push is authorized by this plan |
| Coding standards: style, typing, docstrings | PEP 8/Ruff, type hints at public and cryptographic boundaries, docstrings on exported APIs | PASS | Ruff and mypy strict gates; T062 requires parameters, returns, exceptions, and security preconditions in every exported public API docstring |
| Security: sensitive data | No secrets in logs, config, diagnostics, or source control | PASS | Dedicated secret wrappers, redaction rules, secret-canary tests |
| Security: key derivation | Argon2id parameters documented, calibrated, versioned, unique salt | PASS | Approved ranges and 16-byte per-keyfile salt |
| Security: domain separation | Versioned labels for every key and stream | PASS | Architecture label registry |
| Security: keyfile | CSPRNG, ≥256 bits, format/version validation, exact-byte export | PASS | `MKEYFILE` v1 and atomic write rules |
| Security: deterministic generation | Minima guaranteed, modulo bias removed | PASS | Rejection sampling, category slots, Fisher-Yates |
| Security: filesystem | Restrictive permissions | PASS | `0600` files, `0700` directories |
| Security: dependency integrity | Declared, constrained, vulnerability-scanned | PASS | Lock files, `pip-audit`, CI gate |
| Security: review | Independent review before real-world use | PASS (gated) | External review remains a release gate, not a planning blocker |

**Pre-design result**: No violations. No complexity justification is required.

## Project Structure

### Documentation (this feature)

```text
specs/001-two-secret-password-generation/
├── plan.md              # This file
├── research.md          # Phase 0 decisions
├── data-model.md        # Phase 1 entities and constraints
├── quickstart.md        # Phase 1 validation guide
├── contracts/
│   ├── core-api.md      # Public core interface consumed by GUI and tests
│   ├── keyfile-format.md# Binary keyfile contract
│   └── vector-schema.md # Test-vector JSON contract
├── checklists/
│   ├── requirements.md  # Existing spec-quality checklist
│   └── security.md      # Requirements-quality security checklist
├── tasks.md             # Phase 2 output (/speckit.tasks)
└── spec.md              # Approved feature specification
```

### Source Code (repository root)

Setup outputs created by Phase 1 tasks, in addition to the package and test trees below:

```text
pyproject.toml             # Packaging metadata, dependencies, tool configuration (T002)
requirements.txt           # Hash-checked runtime lock file (T003)
requirements-dev.txt       # Hash-checked development lock file (T003)
.github/workflows/ci.yml   # Lint, type, test, coverage, and security gates (T004, T060)
```

```text
src/
└── masterkey/
    ├── __init__.py
    ├── constants.py          # Labels, versions, limits, symbol set, byte offsets
    ├── errors.py             # Typed error taxonomy
    ├── secrets.py            # Passphrase wrapper and redaction
    ├── crypto/
    │   ├── __init__.py
    │   ├── kdf.py            # Argon2id wrapper and parameter validation
    │   ├── hkdf.py           # HKDF-SHA-256 and salt_ctx
    │   └── hmac.py           # HMAC-SHA-256 helpers and constant-time compare
    ├── identity/
    │   ├── __init__.py
    │   └── canonicalize.py   # idnorm-v1
    ├── policy/
    │   ├── __init__.py
    │   ├── model.py          # PasswordPolicy
    │   ├── validation.py     # Policy rules
    │   └── encoding.py       # policy-encode-v1
    ├── keyfile/
    │   ├── __init__.py
    │   ├── format.py         # MKEYFILE v1 parse/serialize
    │   └── service.py        # create/load/verify and atomic write
    ├── generation/
    │   ├── __init__.py
    │   ├── context.py        # Generation context
    │   ├── stream.py         # HMAC keystream and rejection sampler
    │   └── generator.py      # Slots, fill, shuffle, output
    ├── profiles/
    │   ├── __init__.py
    │   ├── model.py          # ServiceProfile
    │   └── versioning.py     # Derivation-relevant change detection
    ├── data/
    │   ├── README.md             # Weak-list provenance, license, and generation method
    │   └── weak_passphrases.txt  # Bundled, local-only warning list (R-16)
    └── versioning.py         # Algorithm and keyfile version dispatch

tests/
├── unit/
│   ├── test_crypto_kdf.py
│   ├── test_crypto_hkdf.py
│   ├── test_crypto_hmac.py
│   ├── test_secrets.py
│   ├── test_identity.py
│   ├── test_policy_model.py
│   ├── test_policy_validation.py
│   ├── test_policy_encoding.py
│   ├── test_keyfile_format.py
│   ├── test_keyfile_service.py
│   ├── test_generation_context.py
│   ├── test_generation_stream.py
│   ├── test_generation_generator.py
│   ├── test_profiles_versioning.py
│   ├── test_versioning.py
│   ├── test_vectors_manifest.py
│   └── test_weak_passphrase_list.py
├── integration/
│   ├── test_setup_and_generate.py
│   ├── test_authentication_failures.py
│   ├── test_policy_matrix.py
│   ├── test_bias.py
│   ├── test_portability.py
│   ├── test_secret_canaries.py
│   └── test_offline.py
├── vectors/
│   ├── v1/                 # Committed JSON vectors
│   └── tools/              # Independent reference generator (does not import src)
└── fixtures/               # Synthetic, non-secret fixtures
```

**Structure Decision**: Single Python library with a `src/` layout. The cryptographic and
policy core is isolated from any future GUI. Tests are split into unit, integration, and
vector suites so that the vector gate can run independently. The independent reference
generator lives under `tests/vectors/tools/` and MUST NOT import `src/masterkey`.

## Phase 0: Research

See [research.md](research.md). All technical unknowns are resolved there. No
`NEEDS CLARIFICATION` markers remain.

## Phase 1: Design and Contracts

- Entities and constraints: [data-model.md](data-model.md)
- Core interface: [contracts/core-api.md](contracts/core-api.md)
- Binary keyfile contract: [contracts/keyfile-format.md](contracts/keyfile-format.md)
- Vector schema contract: [contracts/vector-schema.md](contracts/vector-schema.md)
- Validation guide: [quickstart.md](quickstart.md)

## Post-Design Constitution Check

| Gate | Re-check result |
|---|---|
| Security before convenience | PASS — design fails closed and documents residual risks |
| Two-secret model | PASS — verification is embedded in the keyfile and vault-independent |
| Deterministic reproducibility | PASS — every derivation input is explicit and versioned |
| Local-first | PASS — no network path exists in the design |
| Specification before implementation | PASS — plan, checklist, and tasks are the remaining gates |
| Verifiable correctness | PASS — vectors are generated independently and precede implementation |
| Simplicity | PASS — two runtime dependencies; no speculative abstractions |
| Incremental delivery | PASS — tasks are small and ordered by user story |
| Coding standards | PASS — Ruff, mypy strict, and the T062 docstring review gate are specified |
| Scope discipline | PASS — vault, backup, profile persistence, GUI, and session features are excluded |

**Post-design result**: No violations. No entries are required in Complexity Tracking.

## Complexity Tracking

> No constitution violations or justified exceptions.

| Violation | Why Needed | Simpler Alternative Rejected Because |
|---|---|---|
| None | — | — |
