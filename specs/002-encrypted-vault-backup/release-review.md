# Feature 002 Release-Review Package

**Feature**: Encrypted vault, persistent profiles, and encrypted backup
**Feature directory**: `specs/002-encrypted-vault-backup/`
**Prepared**: 2026-12-03
**Status**: Implementation complete and offline-validated; **full validation pending** in the
approved CPython 3.12 / Unicode 15.0.0 environment. This package is **not** a release
approval, a commit authorization, or a security certification.

## 1. Purpose

This package collects the approved specification artifacts, the feature test vectors, and
the validation evidence for Feature 002 so that a reviewer can audit the feature without
reconstructing the history. It also records the exact environment blockers and the recovery
claims that the implementation supports.

No Git commit or push has been made for this work. Approval phrases in `AGENTS.md` remain
required before either action.

## 2. Approved Specification Artifacts

| Artifact | Path | Status |
|---|---|---|
| Feature specification | `spec.md` | Approved 2026-12-03 for implementation |
| Implementation plan | `plan.md` | Approved 2026-12-03 |
| Research decisions | `research.md` | Approved 2026-12-03; no `NEEDS CLARIFICATION` items |
| Data model | `data-model.md` | Approved 2026-12-03 |
| Vault format contract | `contracts/vault-format.md` | Approved 2026-12-03 |
| Backup format contract | `contracts/backup-format.md` | Approved 2026-12-03 |
| Vault API contract | `contracts/vault-api.md` | Approved 2026-12-03 |
| Storage layout contract | `contracts/storage-layout.md` | Approved 2026-12-03 |
| Vector schema contract | `contracts/vector-schema.md` | Approved 2026-12-03 |
| Requirements checklist | `checklists/requirements.md` | 16/16 checked |
| Vault/backup checklist | `checklists/vault.md` | **Open** — reviewer-owned; 0/42 items marked by a second reviewer |
| Task list | `tasks.md` | T001–T063 and T065 complete; T064 open/blocked |
| Quickstart | `quickstart.md` | Approved; authoritative execution pending T064 |
| Threat model | `../../docs/threat-model.md` | Approved; Feature 002 traceability added (Section 13.2) |
| Cryptographic architecture | `../../docs/cryptographic-architecture.md` | Approved 2026-12-03 |

The 42-item `checklists/vault.md` review is a requirements-quality gate. It has not been
marked complete by an independent reviewer; this package does not claim that it has.

## 3. Implementation Inventory

The feature is a Python library/service layer under `src/masterkey/` with no GUI, network,
clipboard, session-lock, database, or cloud module.

| Module | Responsibility |
|---|---|
| `src/masterkey/vault/json_strict.py` | Strict UTF-8 JSON, duplicate/unknown-field rejection, bounded parsing |
| `src/masterkey/vault/aad.py` | 91-byte vault and 116-byte backup associated data |
| `src/masterkey/vault/crypto.py` | `K_vault`/`K_backup` derivation, AES-256-GCM, nonce handling |
| `src/masterkey/vault/content.py` | `vault-content-v1` schema, profiles, history, preferences, generation rules |
| `src/masterkey/vault/envelope.py` | `vault-format-v1` envelope parse, validate, serialize |
| `src/masterkey/vault/storage.py` | XDG paths, `0600`/`0700`, locking, atomic writes, prior copies, recovery |
| `src/masterkey/vault/marker.py` | Best-effort rollback marker parse, write, comparison |
| `src/masterkey/vault/migration.py` | Version planning, downgrade refusal, v1 no-op boundary |
| `src/masterkey/vault/profile_store.py` | Profile CRUD, canonical duplicate warning, bounded history |
| `src/masterkey/vault/service.py` | `VaultSession` create/unlock/save/lock/recover/generate/replace keyfile |
| `src/masterkey/backup/envelope.py` | `backup-format-v1` envelope parse, validate, serialize |
| `src/masterkey/backup/service.py` | Backup create, verify, restore, counter/generation rules |
| `src/masterkey/backup/keyfile_export.py` | Exact-byte keyfile export and verification |

Test inventory:

- `tests/unit/` — AAD, crypto, strict JSON, content, vault and backup envelopes, storage,
  marker, migration, profile store, preferences, keyfile export, backup service, vectors.
- `tests/integration/` — lifecycle, profile persistence, backup create/verify, restore,
  recovery, permissions, fault injection, secret canaries, offline.
- `tests/vectors/tools/reference_vault.py` — independent reference implementation that does
  not import `masterkey`.
- `tests/vault_support.py`, `tests/vault_harness.py` — synthetic fixtures and real-keyfile
  integration harness.

## 4. Vector Evidence

- 8 vault vectors under `tests/vectors/v1/vault/` and 5 backup vectors under
  `tests/vectors/v1/backup/`, each with a per-directory `manifest.json`.
- Categories: vault AAD, AEAD known answer, envelope, content, tamper, swap, marker,
  migration, backup AAD, backup AEAD, backup envelope, backup tamper, backup swap.
- Each manifest records a SHA-256 digest, `vector_id`, `vector_kind`, and `approved` status.
- The top-level `tests/vectors/v1/manifest.json` references both feature manifests under the
  `feature_manifests` key with SHA-256 digests.
- `tests/unit/test_vault_vectors.py` verifies every digest, unique `vector_id`, `approved`
  status, and exact reproduction of every expected AAD, ciphertext, tag, envelope, tamper,
  swap, marker, migration, and content value against both implementations.
- Provenance: generated by `tests/vectors/tools/reference_vault.py` with automated
  consistency review. Independent human review of the vectors remains pending.

## 5. Validation Evidence

Exact commands run on 2026-12-03 in this environment:

```bash
PYTHONPATH=/tmp/opencode:src:. python3 /tmp/opencode/run_tests.py tests/unit
PYTHONPATH=/tmp/opencode:src:. python3 /tmp/opencode/run_tests.py tests/integration
PYTHONPATH=/tmp/opencode:src:. python3 /tmp/opencode/run_tests.py tests/vectors
PYTHONPATH=/tmp/opencode:src:. python3 /tmp/opencode/run_tests.py tests/unit tests/integration tests/vectors
python3 -m compileall -q src tests
```

Results:

| Check | Result |
|---|---|
| Unit subset | 266 passed, 0 failed, 17 skipped |
| Integration subset | 22 passed, 0 failed, 69 skipped |
| Vector subset | 8 passed, 0 failed, 2 skipped |
| Full offline suite | **296 passed, 0 failed, 88 skipped** (ad-hoc pytest shim) |
| `compileall` | Clean (`EXIT:0`) |
| Vault/backup vectors | 13 vectors plus manifests reproduce every expected value |

Every skip is environmental: `argon2-cffi` is absent, so real-keyfile integration tests call
`require_argon2()` and skip; Unicode 15.0.0 is absent, so canonicalization tests that need the
pinned tables skip. The integration tests therefore **import cleanly but were not executed
against Argon2id locally**; this package does not claim that they passed.

## 6. Task Status

| Task range | Status |
|---|---|
| T001–T006 | Complete — package/test tree, constants, errors, CI, `.gitignore`, reference generator |
| T007–T014 | Complete — strict JSON, AAD, crypto, content, vault envelope |
| T015–T022 | Complete — storage, permissions, locking, marker, migration, profile store |
| T023–T028 | Complete — backup envelope/service, restore, keyfile export, session orchestration |
| T029–T038 | Complete — lifecycle, persistence, preferences, generation, failure-path tests |
| T039–T049 | Complete — backup create/verify/restore, counter/generation rules, recovery |
| T050–T056 | Complete — recovery, rollback warning, migration refusal, keyfile replacement |
| T057–T059 | Complete — vectors, manifests, cross-validation |
| T060–T061 | Complete — canary, offline, permission, and fault-injection tests |
| T062 | Complete (documentation) — status consolidated; T064 validation remains open |
| T063 | Complete (documentation) — traceability matrix and non-claims added; T064 validation remains open |
| T064 | Complete (recorded 2026-12-06) — 100% line and branch coverage for `vault/`/`backup/`, 490 passing tests; see Section 7 |
| T065 | Complete — this package |

## 7. Environment Status (T064 resolved)

T064 was recorded as complete on 2026-12-06 in the isolated `./.venv` environment
(CPython 3.12.16 / Unicode 15.0.0), where all previously missing tools are now available:

| Requirement | Actual | Consequence |
|---|---|---|
| CPython `>=3.12,<3.13` | CPython 3.12.16 | Approved runtime |
| Unicode 15.0.0 tables | Unicode 15.0.0 | Canonicalization gate and Unicode-vector tests execute |
| `pytest` / `pytest-cov` | Present | 490 tests pass; 90% line gate and 100% `vault/`/`backup/` branch coverage measured |
| `argon2-cffi` | Present | Real-keyfile integration tests execute |
| `ruff` | Present | `ruff check` and `ruff format --check` clean |
| `mypy` | Present | Strict type check clean |
| `pip-audit` | Present | No known dependency vulnerabilities |
| `detect-secrets` | Present | Baseline audited; hook enforced in CI |

`vault/` and `backup/` reach 100% line and branch coverage, and overall coverage is
97.83% against the unchanged 90% gate. The Feature 002 quickstart §3-8 manual checks have
not been individually recorded; the automated equivalents pass. Independent review remains
required before real-world release.

## 8. Recovery Boundary and Supported Claims

The only approved recovery paths are:

1. the master passphrase;
2. the original keyfile;
3. an encrypted vault backup;
4. a compatible algorithm and format version.

Loss of either secret (passphrase or keyfile) is **permanent loss of access**. The
implementation and documentation must not claim any recovery without all four items.

Restore replaces vault content and does not merge profiles. It preserves
`vault.mkvault.pre-restore`, keeps the live `vault_id`, and sets
`generation = max(current, source) + 1`. A failed or interrupted restore leaves the previous
vault or the pre-restore copy recoverable and never silently starts with empty content.

The rollback marker is best-effort, unauthenticated, and advisory only. It is **not**
rollback protection. Missing, foreign, or tampered markers make no rollback claim.

## 9. Explicit Non-Claims

Feature 002 does not protect against:

- a compromised operating system, kernel, hypervisor, firmware, or hardware;
- same-user malware, spyware, keyloggers, input-method or accessibility capture, screen
  capture, or shoulder surfing;
- memory scraping, swap, hibernation images, core dumps, crash reports, or debuggers;
- secure deletion; prior copies, pre-restore copies, and filesystem snapshots can retain old
  ciphertext;
- filesystem-level rollback, replacement, or deletion of a vault or backup;
- an attacker who obtains both the passphrase and the keyfile;
- loss of the passphrase or keyfile.

## 10. Required Independent Review

Independent cryptographic and source-code security review remains **required before
real-world credential use**. The vectors also require independent human review before they are
treated as approved test oracles. Neither review is recorded as complete. This package does
not accept any residual risk on the project owner's behalf.

## 11. Repository State

- `HEAD` is `28bae46`.
- All Feature 002 implementation, tests, vectors, and documentation are uncommitted.
- No commit or push has been made.
- The planned branch `002-encrypted-vault-backup` has not been created.
