# Tasks: Two-Secret Password Generation

**Input**: Design documents from `/specs/001-two-secret-password-generation/`
**Prerequisites**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md),
[data-model.md](data-model.md), [contracts/](contracts/), [quickstart.md](quickstart.md)

**Tests**: The MasterKey constitution (Principle VI) mandates test-first work and committed
vectors. Test tasks below are required, not optional. Write each failing test before the
implementation task it validates.

**Organization**: Tasks are grouped by user story so each story can be implemented and
validated independently after the shared foundation.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependency on an incomplete task)
- **[Story]**: `US1`, `US2`, `US3`, or `US4` for story phases only
- Every task names an exact file path

**Numbering note**: T059–T062 were added by the 2026-12-03 analysis remediation. They keep
stable task IDs and are listed in Phase 8; the dependency named in each task determines its
execution order. T061 is a pre-implementation gate that MUST complete before T013, and T062
MUST complete before T056 and T058. See [Gate Ordering](#gate-ordering) in Phase 8.

**Execution status (2026-12-09)**: 62 of 62 tasks complete. T003, T043, T055, and T056 are
complete; T003's clean-CI `--require-hashes` evidence is provided by GitHub Actions run #2
(https://github.com/ang-git-spec/masterkey/actions/runs/48407292294, SHA `de90e6b`). Gate 2
formal independent cryptographic and source-code security review remains open before
real-world credential use. No task authorizes a commit or push.

## Path Conventions

Single Python library: `src/masterkey/` and `tests/` at repository root. No GUI, vault,
backup, profile persistence, clipboard, or network module is created by this feature.

## Phase 1: Setup (Shared Infrastructure)

- [x] T001 Create the package and test tree from plan.md: `src/masterkey/` with `crypto/`, `identity/`, `policy/`, `keyfile/`, `generation/`, `profiles/` subpackages, plus `tests/unit/`, `tests/integration/`, `tests/vectors/v1/`, `tests/vectors/tools/`, and `tests/fixtures/`. **Completed 2026-12-03: directories created with seven empty `__init__.py` placeholders; no application code.**
- [x] T002 Create `pyproject.toml` with `requires-python = ">=3.12,<3.13"`, runtime dependencies `argon2-cffi` and `cryptography`, development dependencies (pytest, pytest-cov, ruff, mypy, pip-tools, pip-audit, detect-secrets), and pytest/ruff/mypy configuration.
- [x] T003 Compile hash-checked lock files `requirements.txt` and `requirements-dev.txt` from `pyproject.toml` with pip-tools; depends on T002. **Completed 2026-12-09. Lockfiles compiled and committed (`9f3bcd3`): both are hash-checked (`--generate-hashes`) and `pip-audit` clean. Superseding the 2026-12-06 Option D2 note, `requirements-dev.txt` now pins `setuptools==84.2.1` with wheel/sdist SHA-256 hashes (`182fc63`) because `pip-tools` requires `setuptools` under `--require-hashes` in a clean CPython 3.12 environment. GitHub Actions run #2 (https://github.com/ang-git-spec/masterkey/actions/runs/48407292294, run 2, SHA `de90e6b`) concluded success, including the hashed dependency install and every test/coverage/vector gate. Clean-CI `--require-hashes` evidence is satisfied. Gate 2 formal independent cryptographic and source-code security review remains open before real-world credential use.**
- [x] T004 [P] Create `.github/workflows/ci.yml` to run Ruff, mypy strict, pytest with coverage gates, `pip-audit`, and `detect-secrets` on Ubuntu 24.04 with CPython 3.12.
- [x] T005 [P] Confirm `.gitignore` protects `*.key`, `*.keyfile`, `*.vault`, `vault.json*`, `secrets/`, `.env`, `.env.*`, `*.mkvault*`, `*.mkbackup*`, and `last-seen.json`, and add a `detect-secrets` baseline configuration.
- [x] T006 Create `src/masterkey/constants.py` with version labels (`idnorm-v1`, `policy-encode-v1`, `pwdgen-v1`), HKDF and AAD label registry, byte offsets, limits, and the approved 28-character symbol set.
- [x] T007 Create `src/masterkey/errors.py` with the typed taxonomy, stable error codes, the single generic authentication message, and secret-redaction rules.

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Shared cryptographic, identity, policy, keyfile, generation, and versioning
modules required by every user story.

### Independent reference generator and vectors

- [x] T008 [P] Build `tests/vectors/tools/reference_pwdgen.py` as a standalone reference implementation of `idnorm-v1`, `policy-encode-v1`, the `MKEYFILE` v1 tags, and `pwdgen-v1`; it MUST NOT import `src/masterkey`.
- [x] T009 [P] Generate `tests/vectors/v1/canonicalization-*.json` and `tests/vectors/v1/policy-*.json` with the reference tool, including valid and rejection cases, using synthetic fixtures only.
- [x] T010 [P] Generate `tests/vectors/v1/keyfile-*.json`, `tests/vectors/v1/verification-*.json`, and `tests/vectors/v1/negative-*.json` with the reference tool.
- [x] T011 [P] Generate `tests/vectors/v1/stream-*.json` and `tests/vectors/v1/generation-*.json` with the reference tool, including intermediate fill, shuffle, and pre-shuffle values.
- [x] T012 Create `tests/vectors/v1/manifest.json` and `tests/unit/test_vectors_manifest.py` to verify every manifest SHA-256, unique `vector_id`, and `approved` status; depends on T009–T011.

### Cryptographic primitives

- [x] T013 [P] Write failing tests in `tests/unit/test_crypto_kdf.py` for Argon2id version 19, 16-byte salt, 32-byte output, and rejection outside the approved parameter bounds.
- [x] T014 [P] Write failing tests in `tests/unit/test_crypto_hkdf.py` for `salt_ctx(label)`, distinct `info` labels, and output length 32.
- [x] T015 [P] Write failing tests in `tests/unit/test_crypto_hmac.py` for HMAC-SHA-256 tag vectors and constant-time comparison behavior.
- [x] T016 Implement `src/masterkey/crypto/kdf.py` with an Argon2id `hash_secret_raw` wrapper that validates `Keyfile.time_cost` (3–10 inclusive), `Keyfile.memory_cost` (65536–1048576 KiB inclusive, multiple of 1024), and `Keyfile.parallelism` (1–8 inclusive) per data-model.md before derivation.
- [x] T017 Implement `src/masterkey/crypto/hkdf.py` with HKDF-SHA-256 and `salt_ctx(label) = SHA-256("MasterKey/v1/hkdf-salt" || keyfile_salt || label)`.
- [x] T018 Implement `src/masterkey/crypto/hmac.py` with HMAC-SHA-256 helpers and `hmac.compare_digest` wrappers.

### Secrets and identifier canonicalization

- [x] T019 [P] Write failing tests in `tests/unit/test_secrets.py` and `tests/unit/test_identity.py` for the 12–1024 code-point and 4096-byte passphrase bounds, whitespace-only cases, every R-16 weak-warning heuristic and `PassphraseWarning.reasons` code, `close()` best-effort buffer overwrite, redacted representation, `idnorm-v1` order, whitespace trimming, case folding, control-character rejection, length limits, and the Unicode 15.0.0 drift check.
- [x] T020 Implement `src/masterkey/secrets.py` with an opaque `Passphrase` that validates `MasterPassphrase.text` (12–1024 code points and at most 4096 UTF-8 bytes on the input before NFC, no trimming), applies NFC, stores NFC UTF-8 bytes in a mutable buffer, overwrites that buffer on `close()` on a best-effort basis, and implements `assess_passphrase` returning `PassphraseWarning` with `PassphraseWarning.is_weak` (true exactly when `reasons` is non-empty) and `PassphraseWarning.reasons` (0–4 distinct codes from `SHORT`, `LOW_VARIETY`, `REPEATED_PATTERN`, `COMMON_PHRASE`) per data-model.md and R-16 without rejecting; never expose the value through `repr()`, `str()`, or exceptions; add the bundled `src/masterkey/data/weak_passphrases.txt` list described in R-16.
- [x] T021 Implement `src/masterkey/identity/canonicalize.py` for `idnorm-v1`; enforce `ServiceIdentifier.raw` (1–256 code points), `ServiceIdentifier.canonical` (1–4096 UTF-8 bytes), `AccountIdentifier.raw` (1–320 code points), and `AccountIdentifier.canonical` (1–4096 UTF-8 bytes) per data-model.md; compare `unicodedata.unidata_version` with `UNICODE_VERSION = "15.0.0"` and raise `UnsupportedVersionError` on mismatch.

### Password policy

- [x] T022 [P] Write failing tests in `tests/unit/test_policy_model.py`, `tests/unit/test_policy_validation.py`, and `tests/unit/test_policy_encoding.py` for every policy field, rejection rule, and canonical byte sequence.
- [x] T023 Implement `src/masterkey/policy/model.py` with `PasswordPolicy` and enforce `PasswordPolicy.length` (8–128 inclusive, default 16), `PasswordPolicy.categories` (four booleans, at least one true), `PasswordPolicy.minimums` (four integers 0–128, sum ≤ length, disabled categories exactly 0), `PasswordPolicy.excluded` (0–256 distinct single code points), and `PasswordPolicy.symbol_set_id` (exactly 1) per data-model.md.
- [x] T024 Implement `src/masterkey/policy/validation.py` with the documented rejection order: enabled category required, non-empty allowed set after exclusions, `PasswordPolicy.minimums` not exceeding allowed-set size, and exclusions outside enabled categories dropped from encoding.
- [x] T025 Implement `src/masterkey/policy/encoding.py` for `policy-encode-v1`, producing the 9-byte header plus sorted 4-byte excluded code points and rejecting any invalid `PasswordPolicy.excluded` value.

### Keyfile

- [x] T026 [P] Write failing tests in `tests/unit/test_keyfile_format.py` and `tests/unit/test_keyfile_service.py` for exact 144-byte size, field values, reserved bytes, bounded reads, tag verification, atomic write, `0600` mode, and cleanup.
- [x] T027 Implement `src/masterkey/keyfile/format.py` to parse and serialize the 144-byte record, validating `Keyfile.magic` (`MKEYFILE`), `Keyfile.format_version` (1), `Keyfile.flags` (0), `Keyfile.kdf_id` (1), `Keyfile.kdf_version` (19), `Keyfile.salt` (16 bytes), `Keyfile.key_material` (32 bytes), `Keyfile.verification_tag` (32 bytes), `Keyfile.integrity_tag` (32 bytes), and zeroed reserved bytes per data-model.md.
- [x] T028 Implement `src/masterkey/keyfile/service.py` with `create_keyfile`, `load_keyfile`, and `verify_keyfile`; build `VerificationRecord.tag` and `VerificationRecord.covered_bytes` (bytes 0–79) and return `VerificationResult.ok` plus `VerificationResult.error` from the five-value enum per data-model.md, using atomic write with `0600` and re-read verification.

### Generation

- [x] T029 [P] Write failing tests in `tests/unit/test_generation_context.py`, `tests/unit/test_generation_stream.py`, and `tests/unit/test_generation_generator.py` for context encoding, stream blocks, rejection sampling, category slots, Fisher-Yates shuffle, and output constraints.
- [x] T030 Implement `src/masterkey/generation/context.py` with the internal `GenerationRequest` and enforce `GenerationRequest.k_gen` (32 bytes), `GenerationRequest.algorithm_version` (exactly 1), `GenerationRequest.service_canonical` (1–4096 bytes), `GenerationRequest.account_canonical` (1–4096 bytes), and `GenerationRequest.policy_canonical` (9–1033 bytes) per data-model.md; add the internal, non-exported `_generate_from_request` seam in `src/masterkey/generation/generator.py` for vector tests only.
- [x] T031 Implement `src/masterkey/generation/stream.py` with the `pwdgen-v1` HMAC-SHA-256 keystream, 32-byte blocks as eight `u32be` words, `limit = 2^32 - (2^32 mod n)`, and rejection of `x >= limit`.
- [x] T032 Implement `src/masterkey/generation/generator.py` with category slots, minimum fill, unbiased fill, Fisher-Yates shuffle, and `GeneratedPassword.value` constraints (ASCII, 8–128 characters, exactly `PasswordPolicy.length`, only enabled allowed sets, no exclusions) per data-model.md.

### Versioning and profiles

- [x] T033 [P] Write failing tests in `tests/unit/test_versioning.py` and `tests/unit/test_profiles_versioning.py` for supported and unsupported versions and for canonical-byte change detection.
- [x] T034 Implement `src/masterkey/versioning.py` to accept only `AlgorithmVersion.value` 1 and `KeyfileFormatVersion.value` 1 and raise `UnsupportedVersionError` otherwise, per data-model.md.
- [x] T035 Implement `src/masterkey/profiles/model.py` with an in-memory `ServiceProfile` enforcing `ServiceProfile.service` (1–256 code points), `ServiceProfile.account` (1–320 code points), `ServiceProfile.policy` (valid `PasswordPolicy`), and `ServiceProfile.algorithm_version` (exactly 1) per data-model.md.
- [x] T036 Implement `src/masterkey/profiles/versioning.py` with `plan_profile_change` and `apply_profile_change`, enforcing `ServiceProfile.profile_version` (≥ 1, starts at 1, increments by exactly 1 only on a derivation-relevant change) and requiring explicit confirmation per data-model.md.

**Checkpoint**: Foundation ready. User stories may proceed once the foundational tests pass.

## Phase 3: User Story 1 — Establish two-secret access and generate a password (P1)

**Goal**: Create or load a keyfile, verify both secrets, and generate a deterministic password.
**Independent test**: Create a keyfile, enter a passphrase, define a simple profile, generate
twice, then remove or change one secret and confirm no password is produced.

- [x] T037 [P] [US1] Write `tests/integration/test_setup_and_generate.py` covering keyfile creation, verification, identical repeated generation, changed-secret refusal, weak-passphrase warning, and no password persistence.
- [x] T038 [US1] Implement the end-to-end `generate_password` orchestration in `src/masterkey/generation/generator.py` and wire the keyfile lifecycle in `src/masterkey/keyfile/service.py`, failing closed on every error path.
- [x] T039 [US1] Export only the public API from `src/masterkey/__init__.py` exactly as defined in `contracts/core-api.md`, including `Passphrase`, `PassphraseWarning`, `assess_passphrase`, `Keyfile`, `VerificationResult`, `PasswordPolicy`, `ServiceProfile`, `GeneratedPassword`, and `generate_password`; verify that no raw-`K_gen` generation function, including `_generate_from_request`, is importable from `masterkey`.
- [x] T040 [P] [US1] Write `tests/integration/test_secret_canaries.py` to assert that synthetic passphrases, raw keyfile bytes, derived keys, and generated passwords never appear in logs, exception text, `repr()` output, temporary files, or the repository tree.
- [x] T041 [P] [US1] Write `tests/integration/test_offline.py` to block `socket`, `urllib`, and HTTP client calls and confirm setup, verification, and generation still succeed with zero outbound attempts.
- [x] T042 [US1] Extend `tests/unit/test_keyfile_service.py` with atomicity, `0600` permission, temporary-file cleanup, and re-read verification cases for `src/masterkey/keyfile/service.py`.
- [x] T043 [US1] Execute the scripted setup-and-generate timing check in `quickstart.md` §4 step 1 (the SC-009 timing proxy) and record the measured duration; full quickstart validation runs in T056, and end-user usability testing is deferred to the desktop-interface feature. **Validated 2026-12-06 in isolated `./.venv` (CPython 3.12.16 / Unicode 15.0.0) with the production Argon2id path and unchanged KDF defaults (3 iterations, 65536 KiB, 4 lanes): create→verify→generate total_seconds=0.2324, repeat 0.2588, fresh re-run 0.2765; well under the 120 s SC-009 target.**

## Phase 4: User Story 2 — Configure a basic password policy and receive a compliant password (P2)

**Goal**: Every generated password satisfies length, enabled categories, exclusions, and
minimum counts; impossible policies are rejected before generation.
**Independent test**: Run the policy matrix and confirm 100% compliance and rejection of
impossible policies.

- [x] T044 [P] [US2] Write `tests/integration/test_policy_matrix.py` covering valid policies and every rejection class in FR-025 through FR-033, asserting no password is produced on rejection.
- [x] T045 [US2] Generate and review `tests/vectors/v1/statistics.json` with `tests/vectors/tools/reference_pwdgen.py`, then write `tests/integration/test_bias.py` for SC-011: draw 1,000,000 characters per set from the seeded `pwdgen-v1` stream for uppercase, lowercase, digits, symbols, and the enabled union; run a chi-square goodness-of-fit test at family-wise α = 0.001 with Bonferroni correction for the five sets (per-set α′ = 0.0002); compare against the committed critical values; and fail on any exceedance.
- [x] T046 [US2] Align the approved 28-character symbol set in `src/masterkey/constants.py` with the documented default and add exact-membership tests in `tests/unit/test_policy_encoding.py`.
- [x] T047 [US2] Add table-driven assertions in `tests/unit/test_policy_validation.py` for the documented rejection order and actionable, non-secret messages; update `src/masterkey/policy/validation.py` to match, with no clamping, defaulting, or silent repair.

## Phase 5: User Story 3 — Detect invalid or incompatible secrets (P3)

**Goal**: Wrong, mismatched, damaged, replaced, or unsupported secrets are rejected with a
generic authentication message and no password.
**Independent test**: Exercise wrong passphrase, wrong keyfile, corrupted, truncated,
arbitrary, and unsupported-version inputs.

- [x] T048 [P] [US3] Write `tests/integration/test_authentication_failures.py` covering wrong passphrase, wrong keyfile, mismatched pair, corrupted keyfile, truncated keyfile, empty file, arbitrary file, and unsupported keyfile version, asserting no password and a generic message.
- [x] T049 [US3] Implement the generic authentication mapping in `src/masterkey/errors.py` and `src/masterkey/keyfile/service.py` so failures never distinguish passphrase from keyfile and never include secret or offset values; assert it in `tests/integration/test_authentication_failures.py`.
- [x] T050 [US3] Extend `tests/unit/test_keyfile_format.py` with bounded-read, oversized-file, reserved-byte, and arbitrary-file rejection cases for `src/masterkey/keyfile/format.py`.

## Phase 6: User Story 4 — Reproduce a password later with a compatible version (P3)

**Goal**: Identical inputs and a supported version reproduce the same password across
restarts and compatible installations; unsupported versions are refused.
**Independent test**: Regenerate after a fresh process, copy the keyfile to a second
directory, and attempt an unsupported version.

- [x] T051 [P] [US4] Write `tests/integration/test_portability.py` covering fresh-process regeneration, keyfile copy to a second directory with no separate verification artifact, renamed/moved keyfile, and identical output.
- [x] T052 [US4] Extend `tests/unit/test_versioning.py` and `tests/integration/test_portability.py` with unsupported algorithm and keyfile format version cases that require explicit refusal and no fallback.
- [x] T053 [US4] Extend `tests/unit/test_profiles_versioning.py` with derivation-relevant and non-derivation-relevant change cases, confirmation refusal, and exact `profile_version` increments.
- [x] T054 [US4] Run `tests/vectors/tools/reference_pwdgen.py` against the committed vectors and the implementation in `src/masterkey/` using the internal `_generate_from_request` seam; confirm independent reproduction of every `generation`, `stream`, `keyfile`, and `canonicalization` vector and confirm the seam is not importable from `masterkey`.

## Phase 7: Polish and Cross-Cutting Concerns

- [x] T055 Synchronize `PROJECT_PROGRESS.md`, `PROJECT_SPEC.md`, and the affected `docs/` files with the validated Feature 001 status after T056 completes, including the constitution's temporary Sync Impact Report removal item. **Completed 2026-12-06: the Sync Impact Report block was removed from the constitution and the progress, tasks, release-review, and quickstart documents are synchronized with the validated status. `PROJECT_SPEC.md` and `docs/` required no status changes.**
- [x] T056 [P] Run the full validation suite (pytest with 90% project line coverage and 100% branch coverage for `crypto/`, `policy/`, `keyfile/`, and `generation/`, Ruff, mypy strict, `pip-audit`, `detect-secrets`), run the complete `quickstart.md` sequence including the Unicode 15.0.0 drift check and the SC-011 statistics gate, and record exact results. **Completed 2026-12-06 in isolated `./.venv` (CPython 3.12.16 / Unicode 15.0.0): §1 static checks pass (`ruff format --check`, `ruff check`, `mypy --strict`); §2 490 tests pass with 97.83% overall coverage and 100% line/branch coverage for `crypto/`, `policy/`, `keyfile/`, and `generation/`; §3 vectors and §4 deterministic generation check pass (22/22 checks: timing, mode 0600, verification, passphrase bounds/warnings, in-process and fresh-process determinism, single-field changes, 144-byte portability); §5 negative checks pass; §6 secret-leak check passes with the audited baseline and `detect-secrets-hook`; §7 `pip-audit` and offline checks pass. Unicode drift check passes (`unidata_version == 15.0.0`) and the SC-011 statistics tests pass against the committed critical values.**
- [x] T057 [P] Update the threat-model traceability matrix in `docs/threat-model.md` with the Feature 001 mitigations, residual risks, and the explicit non-claims about compromised operating systems, malware, keyloggers, and clipboard monitors. **Completed 2026-12-03: Section 13.1 added with implementation traceability and explicit non-claims.**
- [x] T058 Prepare a release-review package in `specs/001-two-secret-password-generation/` listing the approved spec, plan, checklist, tasks, vectors, and validation evidence; note that independent security review remains required before real-world use. **Completed 2026-12-03: `release-review.md` created; independent review recorded as required and not yet performed.**

## Phase 8: Analysis Remediation Gates (2026-12-03)

**Purpose**: Close the remaining consistency findings from the 2026-12-03
`/speckit.analyze` report. T059–T061 are review and evidence tasks that write no application
logic; T062 adds docstrings to source code but adds no application behavior.

- [x] T059 [P] Create `src/masterkey/data/README.md` documenting the provenance, license, source date, and generation method of `src/masterkey/data/weak_passphrases.txt`, and add `tests/unit/test_weak_passphrase_list.py` asserting UTF-8 encoding, NFC, case-folded lowercase form, sorted order, 256–10,000 entries, no duplicates, no personal data, and no secrets; depends on T020. **Completed 2026-12-03: 550-entry list and provenance README created; tests pass.**
- [x] T060 [P] Extend `.github/workflows/ci.yml` to record the exact CPython 3.12 patch and `unicodedata.unidata_version` in the job summary and fail the job when the patch is outside 3.12.x or the Unicode version is not 15.0.0; depends on T004.
- [x] T061 Review all 42 items in `checklists/security.md`, record the reviewer, date, and pass/fail or explicit exception for each item, and block T013 and the T058 release-review package until every item is resolved or accepted; this is a planning gate and executes before T013 despite its task ID. **Completed 2026-12-03: 42/42 pass; review record in `checklists/security.md`.**
- [x] T062 Add docstrings to every exported public API in `src/masterkey/` — module-level functions, classes, methods, and public constants — stating parameters, return values, raised exceptions, and security-relevant preconditions per constitution §Coding Standards; configure Ruff `pydocstyle` (`D`) rules in `pyproject.toml` and enforce them in `.github/workflows/ci.yml`; confirm the `masterkey` public surface matches `contracts/core-api.md`; depends on T039 and MUST complete before T056 and T058. **Completed 2026-12-03: docstrings added; pydocstyle configured; `tests/unit/test_public_api.py` verifies the surface and docstrings.**

### Gate Ordering

- **T061** (security checklist review) is a pre-implementation gate: it MUST complete
  before T013, the first cryptographic test task, and before T058.
- **T059** and **T060** may run once T020 and T004 respectively are complete; they do not
  block T013.
- **T062** (public API docstrings) depends on T039, requires the implementation to exist, and
  MUST complete before the full validation run (T056) and the release-review package (T058).
- No Phase 8 task authorizes a commit or push.

## Dependencies and Execution Order

- Phase 1 has no prerequisites.
- Phase 2 depends on Phase 1. Within Phase 2: T008 precedes T009–T011; T012 depends on T009–T011; T016 depends on T013; T017 depends on T014; T018 depends on T015; T020–T021 depend on T019; T023–T025 depend on T022; T027–T028 depend on T026; T030–T032 depend on T029; T034–T036 depend on T033.
- US1 depends on Phase 2 and is the first end-to-end slice.
- US2, US3, and US4 depend on Phase 2; they may run in parallel after US1's orchestration (T038) is stable.
- Phase 7 depends on all selected user stories. T055 depends on T056, so it is not parallel with the validation run.
- Phase 8 gates depend on earlier phases: T059 depends on T020; T060 depends on T004; T061 executes before T013 and gates T058; T062 depends on T039 and gates T056 and T058. T059 and T060 may run in parallel with later phases once their dependencies are met. See [Gate Ordering](#gate-ordering).

## Requirement Coverage Map

| Requirement | Tasks |
|---|---|
| FR-001 | T020, T037, T038, T059 |
| FR-002 | T027, T028, T037 |
| FR-003 | T027 |
| FR-004 | T027, T050 |
| FR-005 | T048, T050 |
| FR-006 | T051 |
| FR-007 | T028, T051 |
| FR-008 | T020, T040 |
| FR-009 | T040 |
| FR-010 | T028 |
| FR-011 | T028, T048 |
| FR-012 | T007, T049 |
| FR-013 | T038, T048 |
| FR-014 | T028, T037 |
| FR-015 | T038 |
| FR-016 | T037, T051 |
| FR-017 | T037, T053 |
| FR-018 | T021 |
| FR-019 | T034, T038 |
| FR-020 | T034, T052 |
| FR-021 | T036, T053 |
| FR-022 | T036, T053 |
| FR-023 | T038, T039 |
| FR-024 | T032, T040 |
| FR-025 | T023, T044 |
| FR-026 | T023, T044 |
| FR-027 | T023, T024, T044 |
| FR-028 | T023, T024, T044 |
| FR-029 | T024, T044 |
| FR-030 | T032, T044 |
| FR-031 | T031, T045 |
| FR-032 | T006, T046 |
| FR-033 | T024, T044 |
| FR-034 | T041 |
| FR-035 | T041 |
| FR-036 | T007, T047 |
| FR-037 | T055, T060 |
| FR-038 | T054 |

## Success Criteria Coverage Map

| Criterion | Tasks |
|---|---|
| SC-001 | T037, T051 |
| SC-002 | T044 |
| SC-003 | T048 |
| SC-004 | T049 |
| SC-005 | T027, T037 |
| SC-006 | T040 |
| SC-007 | T041 |
| SC-008 | T044 |
| SC-009 | T043 |
| SC-010 | T051 |
| SC-011 | T045 |
| SC-012 | T054 |
| SC-013 | T037, T051 |
| SC-014 | T019, T037, T059 |
| SC-015 | T051 |

## Notes

- Tests are mandatory under Constitution Principle VI; do not implement a module before its
  failing tests exist.
- Vectors MUST be generated independently and reviewed before the implementation that they
  validate is accepted.
- No task authorizes a Git commit or push. Approval phrases in `AGENTS.md` are required.
