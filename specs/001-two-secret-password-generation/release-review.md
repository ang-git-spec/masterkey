# Feature 001 Release-Review Package

**Feature**: Two-secret password generation (deterministic core)
**Feature directory**: `specs/001-two-secret-password-generation/`
**Prepared**: 2026-12-03
**Status**: Implementation complete and offline-validated; **full validation pending** in the
approved CPython 3.12 / Unicode 15.0.0 environment. This package is **not** a release
approval, a commit authorization, or a security certification.

## 1. Purpose

This package collects the approved specification artifacts, the committed test vectors, and
the validation evidence for Feature 001 so that a reviewer can audit the feature without
reconstructing the history. It also records what is still missing and why.

No Git commit or push has been made for this work. Approval phrases in `AGENTS.md` remain
required before either action.

## 2. Approved Specification Artifacts

| Artifact | Path | Status |
|---|---|---|
| Feature specification | `spec.md` | Approved 2026-12-03 |
| Implementation plan | `plan.md` | Approved 2026-12-03 |
| Research decisions | `research.md` | Approved 2026-12-03 |
| Data model | `data-model.md` | Approved 2026-12-03 |
| Core API contract | `contracts/core-api.md` | Approved 2026-12-03 |
| Keyfile format contract | `contracts/keyfile-format.md` | Approved 2026-12-03 |
| Vector schema contract | `contracts/vector-schema.md` | Approved 2026-12-03 |
| Security checklist | `checklists/security.md` | 42/42 reviewed; approved 2026-12-03 |
| Task list | `tasks.md` | 62 of 62 tasks complete; T003 completed 2026-12-09 (clean-CI evidence recorded) |
| Quickstart | `quickstart.md` | Approved and executed; results recorded under T056 |
| Threat model | `../../docs/threat-model.md` | Approved; updated with Feature 001 traceability |
| Cryptographic architecture | `../../docs/cryptographic-architecture.md` | Approved 2026-12-03 |

## 3. Implementation Inventory

The core is a Python package under `src/masterkey/` with no GUI, network, vault, backup, or
profile-persistence dependency.

| Module | Responsibility |
|---|---|
| `constants.py` | Version labels, label registry, byte offsets, limits, symbol set |
| `errors.py` | Typed error taxonomy, stable codes, generic authentication message |
| `secrets.py` | `Passphrase`, weak-passphrase assessment, bundled weak list loader |
| `versioning.py` | Algorithm and keyfile format version dispatch |
| `crypto/kdf.py` | Argon2id wrapper and parameter bounds |
| `crypto/hkdf.py` | HKDF-SHA-256 and `salt_ctx` |
| `crypto/hmac.py` | HMAC-SHA-256 and constant-time comparison |
| `identity/canonicalize.py` | `idnorm-v1`, Unicode 15.0.0 gate |
| `policy/model.py` | `PasswordPolicy` value object |
| `policy/validation.py` | Rejection order and allowed sets |
| `policy/encoding.py` | `policy-encode-v1` |
| `keyfile/format.py` | `MKEYFILE` v1 parse/serialize and tags |
| `keyfile/service.py` | Create, load, verify, atomic write, key derivation |
| `generation/context.py` | `GenerationRequest` and context encoding |
| `generation/stream.py` | `pwdgen-v1` keystream and rejection sampling |
| `generation/generator.py` | Category fill, shuffle, `generate_password` |
| `profiles/model.py` | In-memory `ServiceProfile` |
| `profiles/versioning.py` | Profile change planning and version increments |
| `data/weak_passphrases.txt` | Bundled 550-entry weak-passphrase list |
| `data/README.md` | Weak-list provenance and license |

Test inventory:

- `tests/unit/` — crypto, secrets, identity, policy, keyfile, generation, versioning,
  profiles, weak list, public API, manifest.
- `tests/integration/` — setup/generate, secret canaries, offline, policy matrix, bias,
  authentication failures, portability.
- `tests/vectors/` — independent reference generator, deterministic vector generator, and
  cross-validation tests.

## 4. Vector Evidence

- 47 committed vectors under `tests/vectors/v1/`, plus `manifest.json` and `statistics.json`
  (49 JSON files total).
- Categories: canonicalization (7 valid, 5 rejection), policy encoding (4 valid, 10
  rejection), keyfile (1), verification (3), negative (10), stream (3), generation (4).
- `manifest.json` records a SHA-256 digest and `approved` status for every vector.
- `tests/unit/test_vectors_manifest.py` verifies the manifest, digests, uniqueness, versions,
  provenance, and absence of secret hashes.
- `tests/vectors/tools/reference_pwdgen.py` is an independent implementation and does not
  import `src/masterkey`.
- Cross-validation matched the reference generator and the implementation for every
  generation, stream, policy, keyfile, canonicalization, verification, and negative vector.
- `tests/vectors/v1/statistics.json` holds the SC-011 chi-square critical values for the five
  character sets at family-wise α = 0.001 with Bonferroni correction.

## 5. Validation Evidence

### 5.1 Offline suite (this environment)

Command: ad-hoc pytest-compatible runner in `/tmp/opencode/run_tests.py` (pytest is absent).

Result: **164 passed, 0 failed, 22 skipped.**

The 22 skips are all environment-dependent and are not failures:

- `argon2-cffi` is not installed, so production KDF and end-to-end keyfile tests skip.
- `unicodedata.unidata_version` is `16.0.0`, not the pinned `15.0.0`, so `idnorm-v1` tests
  skip behind the documented drift gate.

### 5.2 Static and style checks

- `python3 -m compileall -q src tests` — passed.
- Line length ≤ 100, no trailing whitespace, no tab characters — passed.
- Unused-import scan — passed (only `from __future__ import annotations` false positives).

### 5.3 Proxy end-to-end validation

Because `argon2-cffi` is unavailable, a clearly labelled proxy used the independently
installed `cryptography` Argon2id implementation and relaxed the Unicode gate for ASCII-only
synthetic identifiers. **15/15 checks passed**, including:

- create → verify → generate in 0.279 s (SC-009 target: under 2 minutes);
- keyfile size 144 bytes and mode `0600`;
- deterministic regeneration;
- wrong passphrase rejected and produces no password;
- tampered keyfile rejected;
- weak-passphrase warning is non-blocking;
- `K_pw` matches the committed independent `keyfile-001` vector;
- no temporary files left behind.

This proxy validates the surrounding orchestration and the KDF wrapper interface. It does
**not** replace the production `argon2-cffi` run or the Unicode 15.0.0 vector run.

### 5.4 Public API and secret handling

- `tests/unit/test_public_api.py` verifies the exported surface matches
  `contracts/core-api.md`, every export has a docstring, and no GUI/network import appears in
  the package.
- `_generate_from_request` is internal and is not importable from `masterkey`.
- `Passphrase`, `Keyfile`, `VerificationRecord`, `GenerationRequest`, `GenerationTrace`, and
  `GeneratedPassword` use redacted representations.
- `tests/integration/test_secret_canaries.py` confirms synthetic secrets never appear in
  application or documentation files.
- `tests/integration/test_offline.py` blocks sockets, `urllib`, and HTTP clients during core
  operations.

## 6. Blocked or Pending Items

| Task | Status | Reason |
|---|---|---|
| T003 hash-checked lock files | Completed 2026-12-09 | Lockfiles compiled, hash-checked, and audit clean (`9f3bcd3`). `requirements-dev.txt` pins `setuptools==84.2.1` with wheel/sdist SHA-256 hashes (`182fc63`), superseding the 2026-12-06 Option D2 unpinned-bootstrap note, so `pip-tools` installs under `--require-hashes` in a clean CPython 3.12 environment. GitHub Actions run #2 (https://github.com/ang-git-spec/masterkey/actions/runs/48407292294, SHA `de90e6b`) concluded success, including the hashed install and every test/coverage/vector gate. Gate 2 formal independent cryptographic and source-code security review remains open before real-world credential use. |
| T043 production timing | Validated 2026-12-06 | Production Argon2id in isolated `./.venv` (CPython 3.12.16 / Unicode 15.0.0), KDF defaults unchanged: 0.2324 s (repeat 0.2588 s; fresh 0.2765 s) for create→verify→generate, well under the 120 s SC-009 target |
| T055 final documentation sync | Completed 2026-12-06 | Documents synchronized and the constitution Sync Impact Report removed |
| T056 full validation suite | Completed 2026-12-06 | 490 tests passed; 97.83% overall with 100% line/branch for `crypto/`, `policy/`, `keyfile/`, `generation/`; Ruff/mypy/pip-audit clean; Unicode 15.0.0 drift check passes; SC-011 passes; quickstart §1–§7 executed (22/22 deterministic-generation checks); audited detect-secrets baseline with hook enforcement |

The authoritative validation run must execute in CI (or an equivalent approved environment)
on CPython 3.12.x with Unicode 15.0.0 and `argon2-cffi` installed. It must produce:

- pytest with ≥ 90% project line coverage and 100% branch coverage for `crypto/`, `policy/`,
  `keyfile/`, and `generation/`;
- Ruff, mypy strict, `pip-audit`, and `detect-secrets` results;
- the executed `quickstart.md` sequence, including the Unicode drift check and SC-011 gate.

## 7. Security Review Status

- Project-owner security review: completed and approved 2026-12-03.
- Security checklist: 42/42 items reviewed.
- Threat-model traceability: updated for Feature 001, including residual risks and explicit
  non-claims.
- Clean-CI `--require-hashes` evidence: GitHub Actions run #2
  (https://github.com/ang-git-spec/masterkey/actions/runs/48407292294, SHA `de90e6b`) passed;
  Gate 1 is complete and T003 is recorded complete.
- **Gate 2 independent cryptographic and source-code review: required before real-world use
  and not yet performed.**

This package must not be used to justify production credential use. Independent review does
not replace project-owner approval, and project-owner approval does not replace independent
review.

## 8. Reviewer Checklist

- [ ] Confirm every specification artifact above is the approved revision.
- [ ] Recompute every `manifest.json` SHA-256 digest.
- [x] Run the vector cross-validation on CPython 3.12 / Unicode 15.0.0.
- [x] Run the full T056 validation suite and record exact results.
- [ ] Confirm `argon2-cffi` Argon2id output matches the `keyfile-001` vector.
- [x] Confirm the SC-011 chi-square gate passes on the approved runtime.
- [ ] Confirm no secret, keyfile, vault, or generated password is staged or committed.
- [ ] Confirm the independent security review is complete before release.
- [ ] Obtain the exact commit and push approval phrases from `AGENTS.md` before any Git
  action.

## 9. References

- `spec.md`, `plan.md`, `research.md`, `data-model.md`, `contracts/`, `quickstart.md`
- `checklists/security.md`, `tasks.md`
- `../../docs/threat-model.md`, `../../docs/cryptographic-architecture.md`
- `../../docs/password-generation-spec.md`
- `tests/vectors/v1/manifest.json`, `tests/vectors/v1/statistics.json`
- `tests/vectors/tools/reference_pwdgen.py`, `tests/vectors/tools/generate_vectors.py`
