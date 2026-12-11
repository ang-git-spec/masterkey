# PROJECT_PROGRESS.md — MasterKey Development Progress

**Last updated**: 2026-12-10
**Current phase**: Phase 5 — Testing and Distribution. Pre-Release Gate 1 and Gate 2 are complete:
GitHub Actions run #2
(https://github.com/ang-git-spec/masterkey/actions/runs/48407292294, run 2, SHA
`de90e6b`) concluded successfully with the hashed dependency install and every
test/coverage gate, and Feature 001 T003 is recorded complete. Phase 4 GUI work remains
complete and validated. Run #1 (`48404292072`, SHA `0a87466`) had failed: clean CPython 3.12
lacked `setuptools`, which `pip-tools` requires under `--require-hashes`;
`detect-secrets-hook` scanned `.secrets.baseline` itself via `git ls-files`; and several
latent job defects would have failed later. Fixed in `182fc63` and recorded in `de90e6b`.
Gate 2, the formal independent cryptographic and source-code security review, is complete:
findings M-01, L-01, L-02, and DOC-01 were remediated; informational findings I-01 and I-02
and accepted-design-notes ADN-01 through ADN-05 were acknowledged by the project owner.
Earlier: Wayland clipboard fix `66bdd2e`; GUI remediation `e9b16f3`; 100% line/branch
coverage across the six target packages.
**Current step**: Phase 5 Step 10 release checksum and GPG signing tooling implemented and
locally validated; pending project-owner review before any commit or push.
**Current branch**: `main` (tracking `origin/main`)
**Last successful validation**: 2026-12-10 — isolated `./.venv` (CPython 3.12.16 / Unicode
15.0.0): `python -m compileall -q src tests` PASS; `mypy src` PASS (`0 issues in 72 source
files`); `pip-audit --requirement requirements.txt --requirement requirements-dev.txt` PASS
(`0` known vulnerabilities); full `QT_QPA_PLATFORM=offscreen PYTHONPATH=src pytest -q` PASS
(`512 passed`); `ruff check src tests scripts` PASS (0 errors); `ruff format --check .` PASS
(`211` files); coverage against the unchanged `90%` gate. No keyfile, vault, backup, lock,
marker, `.coverage`, or `.env` files are present in the repository.
**Last confirmed commit**: `026b5b8` — `Record Phase 5 Step 9 packaging and signing-readiness checks`
**Repository state**: `HEAD` is `026b5b8` on `main`, synchronized with `origin/main`. The Step 10
release-signing changes are uncommitted and pending review. No history rewrite or force-push has
occurred.

## Phase 1 — Project Foundation

| Step | Objective | Status |
|---|---|---|
| 1 | Workspace initialization | Completed / validated |
| 2 | Git repository initialization | Completed / validated |
| 3 | GitHub Spec Kit initialization | Completed / validated |
| 4 | Project constitution and persistent documentation | Completed / validated — documentation synchronized; Sync Impact Report removed 2026-12-06 |
| 5 | Foundation validation | Pending |

### Step 1 — Workspace initialization

Status: Completed / validated.

Notes: Project directory created with `docs/`, `src/masterkey/`, `tests/`, and
`.gitignore`.

### Step 2 — Git repository initialization

Status: Completed / validated.

Notes: Local Git repository initialized. Current branch is `main`. Two pre-existing commits
were observed before this documentation task; see the Repository Note below.

### Step 3 — GitHub Spec Kit initialization

Status: Completed / validated.

Notes: Spec Kit CLI 1.4.3 initialized in place with the OpenCode integration and Bash
scripts. `.specify/` and `.opencode/commands/` are populated. All nine `/speckit.*`
commands are available.

### Step 4 — Project constitution and persistent documentation

Status: In progress.

Completed:

- `.specify/memory/constitution.md` created and validated as version 1.0.0, ratified
  2026-12-01.
- Constitution covers security requirements, coding standards, architectural principles,
  testing requirements, documentation standards, development workflow, and governance.
- `AGENTS.md` created with permanent OpenCode instructions.
- `PROJECT_SPEC.md` created with objectives, two-secret architecture, version 1.0 scope,
  postponed items, and preliminary Phase 2 decisions.
- `AI_WORKFLOW.md` created with incremental development, validation, approval gates, and
  Git workflow.
- `PROJECT_PROGRESS.md` created and populated.
- `docs/password-generation-spec.md` created and approved at version 0.1.1: `idnorm-v1`,
  the policy model and `policy-encode-v1`, the `pwdgen-v1` construction and shuffle,
  enforcement, entropy guidance, error codes, vector schema, and requirements traceability.
- `docs/vault-and-backup-spec.md` created and approved at version 0.1.1: vault and backup
  envelopes, approved 91-byte and 116-byte associated-data layouts, content schema with
  bounded profile history, atomic writes, rollback marker, restore, migration, and approved
  decisions V-01 to V-09.
- Both specifications were validated for resolvable relative links, parseable JSON
  examples, unique headings, correct AAD and policy byte counts, and absence of trailing
  whitespace, tabs, unresolved placeholder markers, and absolute paths. They are approved
  for commit; no application code was written.
- On 2026-12-03 the project owner approved decisions V-01 to V-09, approved the two
  specifications, the cryptographic architecture, and the threat model, and authorized
  adding `MasterKey/v1/vault-aad` and `MasterKey/v1/backup-aad` to the architecture label
  registry. D-07 is resolved by V-01. `.gitignore` now also protects `*.mkvault*`,
  `*.mkbackup*`, and `last-seen.json`.

Pending:

- Removal of the temporary Sync Impact Report from the constitution before its eventual
  commit.
- Confirmation that documentation content and status values are accurate.
- External independent security review remains recommended before release; it is not a
  substitute for the approved project-owner review and is not yet recorded.

### Step 5 — Foundation validation

Status: Pending.

Planned validation:

- Confirm all required project files exist.
- Confirm Spec Kit integration and commands are available.
- Confirm no application code or secrets are present.
- Confirm `.gitignore` protects secrets, keyfiles, and vaults.
- Confirm Git status contains only expected project files.
- Obtain project-owner approval before the first commit.

## Phase 2 — Specifications and Security Architecture

Status: Complete for Feature 001 planning. Decisions D-01 to D-10 are approved
(2026-12-02). The threat model, cryptographic architecture, Feature 001 specification, and
generation and vault/backup specifications are approved (2026-12-03). Feature 001 planning
artifacts are approved and implementation has begun under Phase 3.

Artifacts and approvals:

- `docs/threat-model.md` — assets, adversaries, 30 threat scenarios, residual-risk
  register, and explicit limitations. Approved 2026-12-03.
- `docs/cryptographic-architecture.md` — key hierarchy, keyfile format, Argon2id, HKDF,
  AES-256-GCM, canonicalization, generation, versioning, and test-vector structure.
  Decisions D-01 to D-10 are approved; document approved 2026-12-03.
- `PROJECT_SPEC.md` — updated to embedded keyfile verification; decisions D-01 to D-10
  recorded as approved.
- `specs/001-two-secret-password-generation/spec.md` — Feature 001 specification approved
  2026-12-03.
- `specs/001-two-secret-password-generation/` planning artifacts — `plan.md`,
  `research.md`, `data-model.md`, `contracts/`, `quickstart.md`,
  `checklists/security.md`, and `tasks.md` created and under review; uncommitted.
- `README.md`, `LICENSE` (GPL-3.0), `SECURITY.md`, `CONTRIBUTING.md`, and `CHANGELOG.md` —
  required repository documents created at Phase 2 pre-implementation status; independent
  security review is recorded as pending.
- `/speckit.analyze` remediation — critical finding C1, high findings H1–H3, medium findings
  M1–M3, and low findings L1–L8 addressed in the working tree on 2026-12-03. Earlier
  remediation resolved C1 (raw-`K_gen` path) and H1–H8 from the first analysis run.

Planned objectives:

- Define complete functional requirements through Spec Kit.
- Clarify architectural ambiguities.
- Create the formal threat model.
- Define the cryptographic architecture.
- Define the deterministic password-generation algorithm.
- Define keyfile format and verification.
- Define encrypted vault architecture.
- Define recovery and migration strategy.
- Create technical documentation.
- Review and approve the architecture.

Gate: No cryptographic implementation may begin before the Feature 001 plan, checklist, and
tasks are reviewed and approved.

## Phase 3 — Cryptographic Core

Status: In progress. The Feature 001 two-secret password-generation core and the Feature 002
encrypted vault, persistent profiles, encrypted backup, restore, recovery, and migration
boundaries are implemented and offline-validated. Authoritative tool validation and
independent security review remain pending.

Completed for Feature 001:

- Packaging metadata (`pyproject.toml`), CI workflow, `.gitignore` verification, and
  `detect-secrets` baseline.
- Constants, typed errors, and version dispatch.
- Argon2id, HKDF-SHA-256, and HMAC-SHA-256 wrappers.
- Opaque `Passphrase`, weak-passphrase assessment, and the bundled 550-entry weak list.
- `idnorm-v1` identifier canonicalization with the Unicode 15.0.0 drift gate.
- Password policy model, validation, and `policy-encode-v1`.
- `MKEYFILE` v1 format, atomic keyfile service, verification, and generation-key derivation.
- `pwdgen-v1` keystream, unbiased index selection, category fill, shuffle, and
  `generate_password`.
- In-memory service profiles and derivation-relevant change handling.
- Public API exports with docstrings and redacted representations.
- Unit, integration, vector, secret-canary, offline, policy-matrix, bias, authentication, and
  portability tests.
- Threat-model traceability update and the Feature 001 release-review package.

Completed for Feature 002:

- Vault and backup package trees, constants, typed errors, CI gates, `.gitignore` coverage,
  and the standalone reference vector generator.
- Strict JSON, vault/backup AAD, AEAD crypto, content schema, vault and backup envelopes, XDG
  storage, permissions, locking, atomic writes, prior-copy retention, temporary cleanup,
  best-effort rollback marker, and migration boundaries.
- Profile CRUD with canonical duplicate warnings, derivation-relevant history, bounded
  history, and preference handling.
- `VaultSession` create, unlock, save, lock, recovery, profile/preferences/generate, and
  keyfile replacement; backup create, verify, restore; exact-byte keyfile export.
- Unit, integration, vector, permission, fault-injection, secret-canary, and offline tests.
- 13 vault/backup vectors plus per-directory manifests and top-level `feature_manifests`
  digest references.
- Feature 002 threat-model traceability and the release-review package.

Feature 002 task execution record:

| Task | Status | Evidence / note |
|---|---|---|
| T001–T006 | Complete | Package/test tree, constants, errors, CI gates, `.gitignore`, reference generator |
| T007–T014 | Complete | Strict JSON, AAD, crypto, content, and vault envelope |
| T015–T022 | Complete | Storage, permissions, locking, marker, migration, profile store |
| T023–T028 | Complete | Backup envelope, service, restore, keyfile export, session orchestration |
| T029–T038 | Complete | Vault lifecycle, persistence, preferences, generation, failure-path tests |
| T039–T049 | Complete | Backup create/verify/restore, counter/generation rules, recovery |
| T050–T056 | Complete | Recovery, rollback warning, migration refusal, keyfile replacement, re-encryption |
| T057–T059 | Complete | 8 vault + 5 backup vectors, manifests, and cross-validation tests |
| T060–T061 | Complete | Secret-canary, offline, permission, and fault-injection tests |
| T062 | Complete (documentation) | Final Feature 002 status consolidated in this file, `PROJECT_SPEC.md`, and docs; T064 validation remains open |
| T063 | Complete (documentation) | Feature 002 traceability matrix and non-claims added to `docs/threat-model.md`; T064 validation remains open |
| T064 | Complete (recorded) | FR-026 lock-scope gap remediated in code (exclusive advisory lock across the full read-modify-write cycle; contention returns "vault is in use"). Isolated `./.venv` (CPython 3.12.16 / Unicode 15.0.0): `vault/` and `backup/` reach `100%` line and branch coverage; 490 tests pass; overall coverage 97.83% vs. the unchanged 90% gate; Ruff, mypy, and `pip-audit` clean. Automated quickstart equivalents pass; Feature 002 quickstart §3-8 manual checks remain noted for final closure evidence |
| T065 | Complete | `specs/002-encrypted-vault-backup/release-review.md` created with evidence and blockers |

Validation evidence:

- Feature 002 offline suite (ad-hoc pytest shim): 296 passed, 0 failed, 88 skipped. Unit
  subset 266 passed/17 skipped; integration subset 22 passed/69 skipped; vector subset
  8 passed/2 skipped. All skips are `argon2-cffi` or Unicode-15 dependent.
- Vector cross-validation: 8 vault vectors and 5 backup vectors reproduce every expected
  AAD, ciphertext, tag, envelope, tamper, swap, marker, migration, and content result.
- `python3 -m compileall -q src tests` passes.
- Feature 001 evidence remains 164 passed, 0 failed, 22 skipped on its last run; its
  authoritative validation is still pending.

Pending for this phase:

- T064 is recorded as complete on 2026-12-06 (Option C1): `vault/` and `backup/` are at `100%` line and branch coverage, 490 tests pass, and the automated quickstart equivalents pass. Feature 002 quickstart §3-8 manual checks remain noted for final closure evidence.
- FR-026 lock-scope gap: resolved in `3cd9605`. The exclusive advisory lock is held across the full read-modify-write cycle in VaultSession mutation paths; contention returns `StorageError(code=CODE_VAULT_IN_USE)`.
- Feature 001 T003: completed 2026-12-09. Hash-checked lockfiles (`9f3bcd3`) are audit clean; `requirements-dev.txt` pins `setuptools==84.2.1` with hashes (`182fc63`), superseding the 2026-12-06 Option D2 unpinned-bootstrap note; GitHub Actions run #2 (SHA `de90e6b`) passed the clean-CI `--require-hashes` install. T043 timing is recorded (`0.2324 s`, repeat `0.2588 s`, fresh `0.2765 s`; KDF defaults unchanged). T055 and T056 are recorded as complete (quickstart §1–§7 executed; Sync Impact Report removed).
- Independent cryptographic and source-code security review remains required before
  real-world credential use.

## Phase 4 — Desktop Application

Status: Completed for the version 1.0 GUI scope / validated — Step 5 GUI remediation
(`e9b16f3`), the Wayland clipboard-clear fix (`66bdd2e`), and the 2026-12-09 usability and
lock-clearing changes (`a882dde`) are committed. Real-display GUI runtime/UX on the latest
changes was confirmed by the user. Timed clipboard clear (tasks T022–T024) remains
unimplemented and open.

Planned objectives:

- Build the PySide6 application shell.
- Implement navigation.
- Implement the authentication interface.
- Implement the password-generation interface.
- Implement service management.
- Implement profile management.
- Implement security settings.
- Implement backups and recovery.
- Implement clipboard management.
- Perform integration testing.

### GUI remediation (2026-12-08)

Committed as `e9b16f3` (8 source/test files plus the hook-refreshed `.secrets.baseline`):

- Keyfile Export is wired to the active session keyfile with a save dialog, overwrite
  confirmation, and the existing atomic/`0600`/integrity-verified export path.
- Backup Verify now verifies without applying via the session's keyfile and passphrase;
  it does not modify the live vault or marker.
- An explicit Lock button and `Ctrl+L` shortcut call `lock_ui`; idle-lock and `closeEvent`
  behavior are unchanged.
- Keyfile creation is available from the authentication view; it refuses existing paths,
  requires an existing parent directory, uses core `create_keyfile`, and clears the
  passphrase on success without auto-creating a vault.
- Profile Update is wired with explicit confirmation and populates the edit form from the
  selected profile; profile history/version rules stay in the core.

### Clipboard-clear remediation (2026-12-08)

Committed as `66bdd2e` (two GUI helpers, clipboard tests, and the hook-refreshed
`.secrets.baseline`):

- The live real-display walkthrough showed that `QClipboard.clear()` is a no-op on Wayland,
  so the copied password stayed on the clipboard after Clear.
- `clear_if_matches` and `clear_clipboard_if_matches` now suppress an ineffective or
  failing `clear()` and always force `setText("")`; non-matching clipboard content is left
  untouched.
- Tests cover a Wayland-style no-op `clear()` and a raising `clear()`; offscreen assertions
  now require the clipboard to be empty after a matching clear. 495 tests pass.
- A live Wayland probe using the real helpers confirmed both leave the clipboard empty and
  preserve non-matching text.
- Timed clipboard clear (tasks T022-T024) remains unimplemented and open.

### GUI usability and lock-clearing remediation (2026-12-09)

Committed as `a882dde` (12 GUI/test files plus the detect-secrets-refreshed
`.secrets.baseline`):

- `Use Profile ID` sends only the clean selected profile ID to the Generate "Profile ID"
  field, is enabled only for a valid selection, and switches to the Vault tab without
  touching the clipboard.
- Profiles policy controls use a compact 3-row grid; the profile list is bounded to
  80–150 px; action buttons are left-aligned with tight spacing; the window defaults to
  760×620 with a 600×560 minimum.
- Lock now clears the passphrase, keyfile path, profile list/selection/editor/policy/history,
  backup and keyfile export/import paths, Generate profile ID/output, auth status messages,
  and the status line, and disables `Use Profile ID`.
- Typed keyfile-export and backup destinations are honored with overwrite confirmation and
  directory/parent validation; blank paths still use the existing default flows.
- The offscreen suite grew to 502 tests; coverage is `97.63%` overall. The detect-secrets
  baseline refresh changed line numbers and `generated_at` only.
- Real-display GUI runtime/UX on these latest GUI changes was confirmed by the user.

Open gates (Gate 1 closed 2026-12-09; Gate 2 remains open):

- Feature 001 T003 review and clean-CI `--require-hashes` run evidence — complete: GitHub
  Actions run #2 (https://github.com/ang-git-spec/masterkey/actions/runs/48407292294, SHA
  `de90e6b`) passed and T003 is recorded complete.
- Gate 2 formal independent cryptographic and source-code security review sign-off before
  real-world credential use — remains open.

### Pre-release readiness (2026-12-07)

Real-display GUI UX checklist (environment available: Wayland session with `DISPLAY=:0`,
PySide6 6.12.1; launch with `from masterkey.gui import main; main()`):

1. Window opens at 1000×700 and all six tabs render (vault, backup, profiles, security, help).
2. Unlock/create: passphrase masking, show/hide toggle, keyfile browse, generic failure messages.
3. Locking clears passphrase, generated output, and messages; closing the window locks.
4. Generate/copy/clear: clipboard copy works; clear removes only matching text; nothing stays visible.
5. Profiles: add/update/remove, policy bounds, canonical duplicate warning.
6. Backup create/verify/restore after confirmation; wrong keyfile or passphrase fails generically.
7. Keyfile import/verify and export to a private destination.
8. Security settings save/reload (defaults 30 s clipboard, 300 s lock, 15 s reveal); invalid values rejected.
9. High-DPI scaling, keyboard navigation, and no secret in titles, logs, or clipboard after lock.
10. Record each result with synthetic data only; screenshots must contain no secrets.

Independent security review artifact inventory:

- Governing documents: `.specify/memory/constitution.md`, `AGENTS.md`, `PROJECT_SPEC.md`.
- Design: `docs/cryptographic-architecture.md`, `docs/password-generation-spec.md`,
  `docs/vault-and-backup-spec.md`, `docs/threat-model.md` (non-claims and acceptance §14).
- Feature packages: `specs/001-two-secret-password-generation/` and
  `specs/002-encrypted-vault-backup/` (spec, plan, data model, contracts, checklists,
  quickstart, tasks, release-review §7-8 / §10).
- Evidence: 47 + 13 vectors with `manifest.json` digests and `statistics.json`, the 490-test
  suite, coverage artifacts, audited `.secrets.baseline`, hash-checked lockfiles, and
  `.github/workflows/ci.yml`.
- Invariants to review: two-secret model, Argon2id 3/65536/4 within approved ranges,
  per-context HKDF salts and labels, exact 91/116-byte AAD layouts, fresh 12-byte nonces with
  reuse ledger, fail-closed AES-256-GCM, canonical policy encoding, unbiased rejection
  sampling, no invented primitives, and local-only operation.

## Phase 5 — Testing and Distribution

Status: In progress — Gate 1 complete. Phase 4 GUI work and real-display runtime/UX
confirmation are complete. GitHub Actions run #2 passed and Feature 001 T003 is recorded
complete. The remaining gate is Gate 2: formal independent cryptographic and source-code
security review sign-off before real-world credential use.

Planned objectives:

- Complete unit testing.
- Complete integration testing.
- Complete security testing.
- Conduct independent security review.
- Finalize documentation.
- Prepare Debian packaging.
- Configure GitHub Actions.
- Test installation.
- Prepare signed releases.
- Complete release validation.

### Pre-release Gate 1 — GitHub Actions CI remediation (2026-12-09)

The GUI commit `a882dde` and progress commit `0a87466` were pushed to `origin/main`.
GitHub Actions run #1
(https://github.com/ang-git-spec/masterkey/actions/runs/48404292072, run 1, SHA
`0a87466`) failed all three jobs:

- **Dependency and secret scanning** — the dependency audit passed; the secret scan failed
  (exit 3) because `git ls-files` included `.secrets.baseline`, so `detect-secrets-hook`
  scanned the baseline's own embedded hashes and reported 308 self-findings. This was a
  workflow defect, not a newly committed secret.
- **Tests and coverage** and **Lint, format, and type check** — both failed at
  "Install project and development tools" (exit 1), before any project checks ran. A clean
  CPython 3.12 virtualenv reproduction produced the exact cause: `pip-tools` requires
  `setuptools`, which was unpinned and absent from a clean environment, making
  `pip install --require-hashes -r requirements-dev.txt` invalid.
- Several latent defects would also have failed the jobs after installation: the project was
  never installed (unimportable), Mypy could not see PySide6, CI coverage measured untested
  GUI modules, `--fail-under-branch` is not a valid `coverage` option, the vector gate
  lacked `tests/vectors/tools` on `PYTHONPATH`, and Ruff scanned the vendored `.specify`
  scripts.

Fix committed as `182fc63` (`Fix CI hashed install, secret scan, and test scopes`):

- Pin `setuptools==84.2.1` with wheel/sdist SHA-256 hashes in `requirements-dev.txt`.
- Run `detect-secrets-hook --baseline .secrets.baseline` with
  `--exclude-files '^\.secrets\.baseline$'` and commit the refreshed, audited baseline.
- Install the project with `pip install --no-deps --no-build-isolation -e .` after the
  hash-checked dependencies.
- Scope Ruff to `src tests`; run strict Mypy over `src/masterkey` excluding the GUI package;
  keep the GUI out of CI coverage because PySide6 is not a CI dependency.
- Run pytest with `--cov-fail-under=0`, then enforce the unchanged 90% gate with
  `coverage report --fail-under=90 --omit="src/masterkey/gui/*"`; keep the 100% core and
  vault/backup gates; remove the invalid branch option; make the vector gate self-contained.

Unchanged and re-confirmed: the 90% project threshold, the 100% package gates, Argon2id
parameters, cryptographic/storage invariants, and all existing package hashes. A clean
throwaway CPython 3.12 virtualenv reproduced every CI job successfully: hash-checked install,
Ruff format/lint, strict Mypy, 460 unit/integration tests, 99% project gate (GUI omitted),
100% core and vault/backup gates, 20 vector tests, secret scan, and `pip-audit`. Local
full-suite coverage remains `97.63%`.

**Gate 1 closure (2026-12-09).** GitHub Actions run #2
(https://github.com/ang-git-spec/masterkey/actions/runs/48407292294, run 2, SHA
`de90e6b`) concluded **success**. All three jobs passed: "Dependency and secret scanning"
(dependency audit and secret scan), "Lint, format, and type check" (Ruff format, Ruff lint,
strict Mypy), and "Tests and coverage" (hashed install, unit/integration tests, 90% project
gate, 100% core gate, vault/backup gate, vector gate, and coverage artifact upload). The
clean-CI `--require-hashes` evidence is therefore satisfied. Feature 001 T003 is recorded
complete in `tasks.md` and `release-review.md`, with the `setuptools==84.2.1` pin replacing
the old unpinned-bootstrap Option D2 note. Gate 1 is complete. Gate 2 remains open pending
formal independent cryptographic and source-code security review sign-off before real-world
credential use.

### Gate 2 — Independent Security Review (2026-12-09)

The formal independent cryptographic and source-code security review is complete and its
findings have been resolved or formally accepted:

- **M-01 (Medium)** — passphrase not zeroized on session lock / keyfile replacement.
  Remediated in `src/masterkey/vault/service.py`: `VaultSession.lock()` and
  `VaultSession.replace_keyfile()` now call `Passphrase.close()` (guarded) before dropping or
  replacing the passphrase. Covered by `test_lock_closes_passphrase` and
  `test_keyfile_replacement_closes_old_passphrase`.
- **L-01 (Low)** — settings write lacked `fsync`. Remediated in
  `src/masterkey/gui/services/settings_service.py`: `save_settings()` now writes through
  `atomic_write_file` (temporary file, file `fsync`, atomic replace, directory `fsync`,
  mode `0600`). Covered by `test_settings_save_uses_durable_atomic_write`.
- **L-02 (Low)** — directory `fsync` / atomic durability for keyfile export.
  Confirmed `atomic_write_file` in `src/masterkey/vault/storage.py` already fsyncs the
  parent directory, which `export_keyfile` uses; `migrate_vault` in
  `src/masterkey/vault/migration.py` no longer closes the caller's shared passphrase on its
  internal cleanup. Covered by `test_atomic_write_file_fsyncs_file_and_directory`.
- **DOC-01 (Informational)** — `PROJECT_SPEC.md` status line now reflects that the PySide6
  desktop GUI is implemented and the project is in Phase 5 / Gate 2.
- **I-01, I-02, ADN-01..ADN-05** — acknowledged by the project owner as documented
  limitations / accepted design trade-offs (see the independent security review report).

Gate 2 sign-off is recorded in this commit. All validations pass: compileall, mypy,
pip-audit (0 vulnerabilities), pytest (506 passed), ruff check, ruff format. No keyfile,
vault, backup, lock, marker, `.coverage`, or `.env` files are present in the repository.

### Step 7 — Debian packaging and CI/CD workflows (2026-12-10)

Phase 5 Step 7 adds a reproducible Debian binary packaging recipe and CI/CD release
automation in commit `aaa955f`. No KDF parameters, cryptographic/storage invariants,
coverage thresholds, or lock files were changed.

- `packaging/debian/build-deb.sh` builds two unsigned `Architecture: all` packages with
  `dpkg-deb`, without debhelper, network access, or package installation:
  `masterkey` (core library; `Depends: python3 (>= 3.12), python3 (<< 3.13),
  python3-argon2, python3-cryptography`) and `masterkey-gui` (PySide6 interface, launcher,
  desktop entry, icon; `Depends: masterkey (= version), python3-pyside6.qtwidgets`).
- The recipe reads the version from `pyproject.toml`, honors `SOURCE_DATE_EPOCH` (default:
  last commit time), normalizes ownership (`root:root`) and modes, removes bytecode, fails on
  forbidden artifacts, writes `md5sums`, and emits `SHA256SUMS-deb`. Repeated local builds
  produced byte-identical packages, and the extracted packages imported correctly.
- `.github/workflows/ci.yml` gains a `package-deb` job gated by
  `needs: [quality, test, security]` that builds, inspects, checksum-verifies, and uploads
  both packages as `debian-packages`.
- `.github/workflows/release.yml` runs only on `v*` tags: it verifies the tag matches the
  package version and the CPython 3.12 / Unicode 15.0.0 runtime, installs hash-pinned
  dependencies, runs Ruff, strict Mypy, `pip-audit`, the secret scan, and the coverage and
  vector gates, builds Python and Debian artifacts, and creates or updates a **draft** GitHub
  Release with combined `SHA256SUMS`. It refuses to modify an already published release.
- Documentation updated: `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`,
  `docs/build.md`, `docs/installation.md`, and `packaging/debian/README.md`.

The `.deb` files are an unsigned preview of the packaging pipeline. The packages enforce the
approved CPython 3.12 runtime gate through `python3 (<< 3.13)`. Ubuntu 24.04 provides Python
3.12 but does not package PySide6, while Debian 13+ and newer Ubuntu releases ship PySide6
with newer Python; the virtual-environment installation remains the supported GUI route on
24.04. No release, PPA, Debian archive, or PyPI publication is configured.

### Step 9 — Debian installation and release-readiness checks (2026-12-10)

Step 9 validated the packaged artifacts in isolated temporary roots under `/tmp/opencode`.
No host package was installed, and no release, signature, tag, or publication was created.

- Built both `.deb` files and confirmed `sha256sum -c SHA256SUMS-deb`, byte-identical repeated
  builds, expected control fields and dependencies, the module/launcher/desktop/icon layout,
  `md5sums`, documentation, and the absence of bytecode, tests, specs, keyfiles, vaults,
  backups, `.env`, markers, and lock files.
- Installed both packages into a throwaway `dpkg --root` with `--force-depends` because the
  distribution dependencies are absent from the fake root: both reached `ii`,
  `dpkg --verify` passed, the installed tree imported `masterkey` and `masterkey.gui` with the
  bundled weak-passphrase data, and the launcher passed `sh -n`.
- Removed both packages from a second clean root: `dpkg --remove` deleted every package-owned
  file and directory without warnings, and the host `dpkg` database remained untouched. A
  first root where the installed modules had been imported as an unprivileged user retained
  runtime `__pycache__` files, which the binary-only recipe does not own; a real root-owned
  install is not writable by non-root users, and a future `dh_python3` source package would
  manage bytecode.
- Built the wheel and sdist from an archived copy of `HEAD` with `python -m build
  --no-isolation`; the wheel installed into a temporary `--target` directory without changing
  `./.venv`, imported the core and GUI, and both artifacts contained no secrets. A combined
  `SHA256SUMS` over both `.deb` files, the wheel, and the sdist verified.
- Signing readiness: GnuPG 2.4.8 and OpenSSL are present, but no GPG public/secret key or Git
  signing key exists. `cosign`, `gh`, `debsign`/`devscripts`, `dpkg-sig`, `apt-ftparchive`, and
  `reprepro` are not installed. Both `.deb` archives contain only `debian-binary`,
  `control.tar.zst`, and `data.tar.zst` (no `_gpgorigin`), so artifacts remain unsigned.
  Checksums provide integrity, not authenticity; signing and release publication remain
  blocked on project-owner key or identity provisioning and were not performed.

This step is a validation and readiness record, not a release.

### Step 10 — Release artifact checksums and GPG signing tooling (2026-12-10)

Phase 5 Step 10 adds reproducible release checksum and detached-signature support. No KDF
parameters, cryptographic/storage invariants, coverage thresholds, or dependency lock files were
changed, and no private key, keyring, or secret is committed.

- `scripts/release-sign.sh` writes a sorted `SHA256SUMS` over `*.deb`, `*.whl`, and `*.tar.gz`
  artifacts. With `--sign` it creates a detached ASCII-armored `SHA256SUMS.asc` and then
  verifies the signature and every listed artifact; `--verify` checks an existing signature,
  optional fingerprint pin, and all checksums without regenerating them. Options cover the
  artifact/output directory, key ID, required fingerprint, GnuPG home, and the name of the
  passphrase environment variable.
- Non-interactive signing reads the passphrase only from an environment variable
  (`MASTERKEY_GPG_PASSPHRASE` by default) and passes it to GnuPG over standard input with
  `--pinentry-mode loopback --passphrase-fd 0`, so it never appears in `argv`, output, or logs.
  Unprotected keys sign without a passphrase. The script fails on missing tools, an empty
  artifact set, a bad signature, a fingerprint mismatch, a missing artifact, or a checksum
  mismatch.
- `.github/workflows/release.yml` now imports a key into a `0700` directory under `RUNNER_TEMP`
  only when `RELEASE_GPG_PRIVATE_KEY` is configured. Signed builds use
  `RELEASE_GPG_PASSPHRASE`, `RELEASE_GPG_KEY_ID`, and `RELEASE_GPG_FINGERPRINT`, verify the
  signature and artifacts, gate draft creation on `SHA256SUMS.asc`, and always kill
  `gpg-agent` and delete the temporary keyring. Without the private key, the job creates an
  unsigned draft and emits a warning.
- `tests/unit/test_release_signing.py` adds five tests with a temporary `GNUPGHOME`: sorted and
  artifact-scoped checksums, refusal of an empty directory, detached sign/verify plus artifact
  and checksum tampering, unexpected-fingerprint refusal, and passphrase-protected signing
  through the environment variable.
- Documentation updated: `packaging/debian/README.md`, `docs/build.md`, `docs/installation.md`
  (new Section 9 user verification flow), and `CHANGELOG.md`.

No project GPG key exists and no signature was produced for a real release. Checksums without a
valid signature provide integrity but not authenticity; the signature authenticates
`SHA256SUMS`, and users must confirm the signing fingerprint through an independent channel.

## Validation Log

| Date | Task | Result |
|---|---|---|
| 2026-12-01 | Git repository initialization | Passed — repository present on branch `main` |
| 2026-12-01 | Spec Kit initialization | Passed — `.specify/` populated; OpenCode integration installed |
| 2026-12-01 | Constitution v1.0.0 | Passed — no unresolved placeholders; required headings present; no trailing whitespace |
| 2026-12-02 | Persistent documentation creation | Passed structural checks — all four files present; no unresolved placeholders; no trailing whitespace; owner content review pending |
| 2026-12-02 | AGENTS.md filename correction | Passed — malformed trailing-space path backed up and removed; Git tracks exactly one `AGENTS.md`; corrected file hash unchanged; all 11 sections verified |
| 2026-12-03 | Feature 001 `/speckit.analyze` remediation | Passed — C1 and H1–H8 resolved; 38/38 functional requirements and 15/15 success criteria mapped; 61 tasks; no application code |
| 2026-12-03 | Second Feature 001 `/speckit.analyze` remediation | Passed — C1 root documents created; H1–H3, M1–M3, and L1–L8 addressed; 38/38 functional requirements and 15/15 success criteria mapped; 62 tasks; no application code |
| 2026-12-03 | Phase 2 documentation commit | Passed — 21 files, 2,900 insertions; staged set contained no secrets, keyfiles, or vaults; commit `c71e127` created on `main`; no push |
| 2026-12-03 | T061 security checklist review | Passed — 42/42 items reviewed; CHK028 and CHK041 resolved by an approved concurrency/shared-use assumption; T013 gate closed |
| 2026-12-03 | T001 package and test tree | Passed — created `src/masterkey/{crypto,identity,policy,keyfile,generation,profiles}`, `tests/{unit,integration,vectors/v1,vectors/tools,fixtures}`, and seven 0-byte `__init__.py` files; no application code |
| 2026-12-03 | Feature 001 implementation T002–T062 | Passed with documented blockers — 58/62 tasks complete; `pyproject.toml`, CI, crypto, secrets, identity, policy, keyfile, generation, versioning, profiles, public API, and tests created; T003, T043, T055, T056 remain blocked or partial |
| 2026-12-03 | Feature 001 committed vectors | Passed — 47 vectors plus `manifest.json` and `statistics.json` generated; SHA-256 manifest verified; reference generator and implementation reproduce every vector |
| 2026-12-03 | Feature 001 offline suite | Passed — 164 passed, 0 failed, 22 skipped with an ad-hoc pytest shim; skips are `argon2-cffi` or Unicode-15 dependent |
| 2026-12-03 | Feature 001 proxy end-to-end | Passed — 15/15 checks; create→verify→generate 0.279 s; `K_pw` matches `keyfile-001`; clearly labelled as a `cryptography` proxy, not the production `argon2-cffi` run |
| 2026-12-03 | Feature 001 static checks | Passed — `compileall`; line length ≤ 100; no trailing whitespace or tabs; no unused imports |
| 2026-12-03 | T057 threat-model traceability | Passed — Feature 001 implementation traceability, residual risks, and explicit non-claims recorded in `docs/threat-model.md` |
| 2026-12-03 | T058 release-review package | Passed — `specs/001-two-secret-password-generation/release-review.md` created with artifacts, vectors, offline and proxy evidence, blockers, and independent-review requirement |
| 2026-12-03 | Feature 002 unit suite | Passed — 266 passed, 0 failed, 17 skipped (argon2/Unicode); vault/backup AAD, crypto, JSON, content, envelopes, storage, marker, migration, profiles, preferences, keyfile export, backup service, vectors |
| 2026-12-03 | Feature 002 integration suite | Passed import and skip checks — 22 passed, 0 failed, 67 skipped; argon2-dependent lifecycle, backup, restore, recovery, permission, fault-injection, canary, and offline tests cannot execute locally |
| 2026-12-03 | Feature 002 vectors | Passed — 8 vault + 5 backup vectors and manifests reproduce every expected value; 8 passed, 2 skipped |
| 2026-12-03 | Feature 002 offline suite | Passed — 296 passed, 0 failed, 88 skipped with the ad-hoc pytest shim; skips are `argon2-cffi` or Unicode-15 dependent |
| 2026-12-03 | Feature 002 static checks | Passed — `python3 -m compileall -q src tests` clean; no application toolchain available for Ruff/mypy/pip-audit/detect-secrets |
| 2026-12-03 | T062/T063 Feature 002 documentation | Passed — final status recorded in `PROJECT_PROGRESS.md` and `PROJECT_SPEC.md`; Feature 002 traceability and non-claims added to `docs/threat-model.md` |
| 2026-12-03 | T065 Feature 002 release-review package | Passed — `specs/002-encrypted-vault-backup/release-review.md` created with artifacts, evidence, blockers, recovery boundary, and independent-review requirement |
| 2026-12-06 | Step 5 dependency and lockfile update | Passed — `cryptography>=50.0.0,<51` (`50.0.2`), dev `pytest>=9.0.3,<10` (`9.2.0`), hash-checked `requirements.txt` / `requirements-dev.txt`; KDF, invariants, and 90% gate unchanged; `.venv` upgraded, `pip check` clean, `pip-audit` 0 findings for `.venv`/both lockfiles; compileall PASS, mypy PASS (0 issues in 72 files), pytest PASS (426 passed), coverage 94.07% |
| 2026-12-06 | Step 5 ruff format/autofix | Passed — `ruff format .` clean across 203 files; `ruff check --fix src tests` fixed 119 and left 156 (115 `src` / 41 `tests`); `B009` autofix in `crypto/kdf.py` retained via targeted `# type: ignore[attr-defined]`; two Spec Kit contract code fences reformatted (kept per owner decision); compileall PASS, mypy PASS (0 issues in 72 files), pip-audit PASS (0 known vulnerabilities), pytest PASS (426 passed), coverage 94.10% (statements 3741 -> 3762, missed unchanged at 173) |
| 2026-12-06 | Step 5 branch-coverage tests | Passed — 4 test modules / 64 tests / 897 insertions committed as `0407152`; `100%` line and branch coverage across `crypto/`, `policy/`, `keyfile/`, `generation/`, `vault/`, and `backup/`; overall `97.50%` (3762 statements, 81 missed; 1000 branches, 38 missed, 28 partial) vs. unchanged `90%` gate; T043 `total_seconds=0.2324` (repeat `0.2588`) with KDF parameters unchanged; compileall PASS; mypy PASS (0 issues in 72 files); pip-audit PASS (0 known vulnerabilities); pytest PASS (490 passed in 31.52s); `ruff format --check .` PASS (207 files); `ruff check src tests` 156 errors (115 `src` / 41 `tests`) with the 4 new test files clean |
| 2026-12-06 | Step 5 ruff lint/format remediation | Passed — 60 files (41 `src`, 19 `tests`; 563 insertions, 140 deletions) committed as `ffb9545`; 89 docstrings added; security triage (`contextlib.suppress`, justified `noqa` for `S105`/`S103`/`S603`/`N802`/`N818`, `tmp_path` in tests, narrowed blind exceptions, `_require_unlocked()` preserved); reviewed unsafe autofixes (`SIM105`, `RUF059`, `PT018`, `RUF005`) and manual fixes (`SIM117`, `PT012`, `E501`, `E741`, `N813`); KDF parameters, crypto/storage invariants, thresholds, and lockfiles untouched; compileall PASS; mypy PASS (0 issues in 72 files); pip-audit PASS (0 known vulnerabilities); pytest PASS (490 passed); `ruff check src tests` PASS (0 errors); `ruff format --check .` PASS (207 files); re-measured coverage `97.83%` overall with `100%` line/branch for all six target packages vs. unchanged `90%` gate; the pre-existing probabilistic flake in `test_tampered_nonce_ciphertext_tag_and_aad_metadata_fail_authentication` was observed once and passes on rerun/isolation |
| 2026-12-06 | Step 5 final gate closure | Passed with open items recorded — detect-secrets Option A1 (194 synthetic findings audited `is_secret: false`; CI tightened to `detect-secrets-hook` plus an unaudited-entry guard); flaky lifecycle mutation lambdas made deterministic (20/20 isolated runs); T043 recorded (0.2324 s / repeat 0.2588 s / fresh 0.2765 s, KDF defaults unchanged); T064 recorded under C1 (100% `vault/`/`backup/` line and branch coverage, 490 tests, automated quickstart equivalents; §3-8 manual status noted); T056 evidence (Unicode 15.0.0 drift, SC-011, Quickstart §7); T003 Option D2; T055 sync including constitution Sync Impact Report removal; compileall PASS; mypy PASS (0 issues in 72 files); pip-audit PASS; pytest PASS (490 passed); `ruff check` PASS (0 errors); `ruff format --check` PASS (207 files) |
| 2026-12-06 | T056/T055 quickstart completion | Passed — quickstart §1–§7 executed in isolated `./.venv` (CPython 3.12.16 / Unicode 15.0.0): static checks pass; 490 tests; 97.83% overall with 100% line/branch for `crypto/`, `policy/`, `keyfile/`, `generation/`; vectors and SC-011 pass; §4/§5 executed with 22/22 deterministic-generation checks and negative checks; audited detect-secrets baseline + hook; `pip-audit` and offline checks pass; Unicode drift check passes; T056 and T055 marked complete in `tasks.md` and `release-review.md` |
| 2026-12-07 | Pre-release readiness documentation | Passed — T064 status refreshed in `specs/002-encrypted-vault-backup/release-review.md` §7 and GUI environment/launch notes refreshed in `specs/003-desktop-application/quickstart.md`; committed as `27115cb`; real-display GUI UX checklist and independent-review artifact inventory recorded; compileall PASS; mypy PASS (0 issues in 72 files); pip-audit PASS; pytest PASS (490 passed); `ruff check` PASS (0 errors); `ruff format --check` PASS (207 files) |
| 2026-12-08 | Step 5 GUI remediation | Passed — 8 source/test files plus hook-refreshed `.secrets.baseline` committed as `e9b16f3`; export, session-backed verify, Lock button/Ctrl+L, standalone keyfile creation, and profile Update wiring; 3 new tests (493 total); full suite PASS; targeted lifecycle tamper test plus `tests/gui/` PASS; overall branch coverage 97.58% vs. unchanged 90% gate; compileall PASS; mypy PASS (0 issues in 72 files); pip-audit PASS; `ruff check` PASS; `ruff format --check .` PASS (207 files); three gates remain open |
| 2026-12-08 | Wayland clipboard-clear fix | Passed — 3 files (two GUI helpers and clipboard tests) plus hook-refreshed `.secrets.baseline` committed as `66bdd2e`; `clear_if_matches` and `clear_clipboard_if_matches` now force `setText("")` after `clear()`; no-op/raising-clear tests added; 495 tests pass; live Wayland probe confirmed empty clipboard and preserved non-matching text; compileall PASS; mypy PASS (0 issues in 72 files); pip-audit PASS; `ruff check` PASS; `ruff format --check .` PASS (207 files); three gates remain open |
| 2026-12-09 | Phase 5 transition / GUI usability and lock clearing | Passed — 12 GUI/test files plus detect-secrets-refreshed `.secrets.baseline` committed as `a882dde`; Use Profile ID, compact Profiles policy/layout (760×620 default, 600×560 minimum), full lock clearing of keyfile/profile/history/backup/export/Generate fields, and typed backup/keyfile destinations; 502 tests pass; coverage 97.63% vs. unchanged 90% gate; compileall PASS; mypy PASS (0 issues in 72 files); pip-audit PASS; `ruff check` PASS; `ruff format --check .` PASS (207 files); real-display GUI runtime/UX confirmed by user; two gates remain open |
| 2026-12-09 | Pre-release Gate 1 CI remediation | Passed locally and in a clean-CI simulation — run #1 (SHA `0a87466`) failed all three jobs: secret scan exit 3 because `git ls-files` included `.secrets.baseline` (308 self-findings), and both install steps exit 1 because unpinned `setuptools` is required by `pip-tools` under `--require-hashes`. Fixed in `182fc63`: `setuptools==84.2.1` pinned with hashes; baseline excluded and refreshed; editable project install; Ruff scoped to `src tests`; strict Mypy excludes GUI; CI coverage omits GUI and keeps the unchanged 90% and 100% gates; invalid coverage option removed; vector gate self-contained. Clean throwaway CPython 3.12 venv: hashed install PASS, Ruff format/lint PASS, strict Mypy PASS, 460 tests PASS, project gate 99%, core/vault gates 100%, 20 vectors PASS, secret scan PASS, pip-audit PASS. Gate 1 was then closed by run #2; Gate 2 remains open pending independent review |
| 2026-12-09 | Gate 1 closure / T003 completion | Passed — GitHub Actions run #2 (https://github.com/ang-git-spec/masterkey/actions/runs/48407292294, run 2, SHA `de90e6b`) concluded success across all three jobs: dependency audit and secret scan; Ruff format, Ruff lint, and strict Mypy; and hashed install, unit/integration tests, 90% project gate, 100% core gate, vault/backup gate, vector gate, and artifact upload. Clean-CI `--require-hashes` evidence satisfied; Feature 001 T003 recorded complete in `tasks.md` and `release-review.md` with the `setuptools==84.2.1` pin superseding the old Option D2 note. Gate 1 complete; Gate 2 remains open pending formal independent cryptographic and source-code security review sign-off |
| 2026-12-10 | Phase 5 Step 7 Debian packaging and CI/CD | Passed — added `packaging/debian/` (reproducible two-package `dpkg-deb` recipe with byte-identical rebuilds, `md5sums`, and `SHA256SUMS-deb`), a `package-deb` CI job gated on quality/test/security, and a tag-only `release.yml` that verifies gates and prepares a draft release; changed no KDF, crypto/storage, coverage-threshold, or lockfile content; compileall PASS; mypy PASS (0 issues in 72 files); pip-audit PASS (0 known vulnerabilities); pytest PASS (507 passed in 30.96s); `ruff check` PASS; `ruff format --check .` PASS (210 files); secret scan clean; no keyfile/vault/backup/lock/marker/`.coverage`/`.env` files; `.deb` builds are unsigned preview packages |
| 2026-12-10 | Phase 5 Step 9 Debian install and release readiness | Passed with signing/publication blocked — built both `.deb` files (`sha256sum -c` OK, byte-identical rebuilds, expected metadata/contents/`md5sums`) and installed, `dpkg --verify`-checked, imported from, and removed them in isolated `dpkg --root` trees (both `ii`, clean removal, host DB untouched); built and installed wheel/sdist from archived `HEAD` into a temp target (import OK, no secrets); combined `SHA256SUMS` verified; no GPG keys or `cosign`/`gh`/`debsign`/`dpkg-sig`/`reprepro` available, archives unsigned; compileall PASS; mypy PASS (0 issues in 72 files); pip-audit PASS; pytest PASS (507 passed in 31.59s); `ruff check` PASS; `ruff format --check .` PASS (210 files); secret scan clean |
| 2026-12-10 | Phase 5 Step 10 release checksums and GPG signing tooling | Passed — added `scripts/release-sign.sh` (sorted artifact-scoped `SHA256SUMS`; detached ASCII-armored `SHA256SUMS.asc`; `--sign`/`--verify`, key ID, fingerprint pin, `GNUPGHOME`, and passphrase-env options; passphrase over stdin only), five tests using a temporary `GNUPGHOME` under `/tmp/opencode` (checksum scope/sort, empty-dir refusal, sign/verify plus artifact and checksum tampering, fingerprint mismatch, protected-key environment signing), optional signed release-workflow path with `0700` temporary keyring and always-cleanup, and documentation updates (`packaging/debian/README.md`, `docs/build.md`, `docs/installation.md` Section 9, `CHANGELOG.md`); manual GPG 2.4.8 probes confirmed unprotected and protected-key signing, wrong-passphrase failure, fingerprint pinning, and tamper detection; compileall PASS; mypy PASS (0 issues in 72 files); pip-audit PASS (0 known vulnerabilities); pytest PASS (512 passed in 32.69s); `ruff check src tests scripts` PASS; `ruff format --check .` PASS (211 files); secret scan clean; no private key, keyring, or secret committed; no real release signature produced |

## Commit Log

| Date | Commit hash | Task | Branch | Scope |
|---|---|---|---|---|
| 2026-12-01 | `8fa75cc` | Constitution and Spec Kit foundation | `main` | Pre-existing; not created by this task |
| 2026-12-02 | `a6937bc` | Context7 configuration and initial agent instructions | `main` | Pre-existing; not created by this task |
| 2026-12-02 | `5adc730` | Persistent project documentation and AGENTS.md filename correction | `main` | Committed; includes all four documentation files |
| 2026-12-02 | `8b0ea78` | Record documentation commit hash in project progress | `main` | Committed |
| 2026-12-02 | `ebc8ab7` | Feature 001 two-secret password generation specification | `main` | Committed; specification and quality checklist |
| 2026-12-02 | `e538684` | Record Feature 001 specification commit in project progress | `main` | Committed |
| 2026-12-02 | `107bbe4` | Threat model and cryptographic architecture | `main` | Committed; `docs/` artifacts |
| 2026-12-03 | `0dc5995` | Approve D-01 to D-10 and resolve verification model | `main` | Committed; `PROJECT_SPEC.md`, architecture, progress |
| 2026-12-03 | `1105c86` | Record architecture approval commit in project progress | `main` | Committed; progress record |
| 2026-12-03 | `29f1d65` | Synchronize project progress with committed history | `main` | Committed; progress record |
| 2026-12-03 | `68b3b3c` | Update project progress | `main` | Committed; progress record |
| 2026-12-03 | `704087f` | Add generation and vault/backup specifications | `main` | Committed; `docs/` artifacts |
| 2026-12-03 | `9e72071` | Update project progress | `main` | Committed; progress record |
| 2026-12-03 | `c71e127` | Add Phase 2 repository documentation and Feature 001 planning artifacts | `main` | Committed; root documents, docs, specification, plan, contracts, checklists, and tasks |
| 2026-12-03 | `08ea0af` | Update project progress | `main` | Committed; progress record |
| 2026-12-03 | `ccf2146` | Add Feature 001 two-secret password generation core | `main` | Committed; 120 files, 9,765 insertions, 167 deletions — core, tests, vectors, packaging, CI, and documentation |
| 2026-12-03 | `28bae46` | Approved project progress | `main` | Committed; progress record |
| 2026-12-06 | `0407152` | Add focused branch-coverage tests for core and storage packages | `main` | Committed; 4 test modules, 64 tests, 897 insertions; 100% line/branch across `crypto/`, `policy/`, `keyfile/`, `generation/`, `vault/`, `backup/`; 97.50% overall; no push |
| 2026-12-06 | `ffb9545` | Remediate ruff lint and formatting findings | `main` | Committed; 60 files (41 `src`, 19 `tests`), 563 insertions, 140 deletions; `ruff check src tests` and `ruff format --check .` clean; 97.83% overall; no push |
| 2026-12-08 | `e9b16f3` | Fix GUI export, verify, lock, keyfile creation, and profile update | `main` | Committed; 9 files (8 GUI/test files plus `.secrets.baseline`), 911 insertions, 438 deletions; 493 tests; 97.58% coverage; no push |
| 2026-12-08 | `66bdd2e` | Fix Wayland clipboard clearing in GUI helpers | `main` | Committed; 4 files (two GUI helpers, clipboard tests, `.secrets.baseline`), 77 insertions, 6 deletions; 495 tests; live Wayland clipboard verification; no push |
| 2026-12-09 | `a882dde` | Improve GUI usability and lock clearing | `main` | Committed; 13 files (12 GUI/test files plus `.secrets.baseline`), 717 insertions, 52 deletions; Use Profile ID, compact Profiles layout, full lock clearing, typed backup/keyfile destinations; 502 tests; 97.63% coverage; pushed to `origin/main` |
| 2026-12-09 | `0a87466` | Record Phase 5 transition and GUI validation status | `main` | Committed; progress record only; pushed to `origin/main` |
| 2026-12-09 | `182fc63` | Fix CI hashed install, secret scan, and test scopes | `main` | Committed; 3 files (`.github/workflows/ci.yml`, `requirements-dev.txt`, `.secrets.baseline`), 24 insertions, 10 deletions; pin `setuptools==84.2.1` with hashes, exclude/refresh baseline, editable project install, scoped Ruff/Mypy and GUI-omitted CI coverage, corrected vector/coverage commands; pushed to `origin/main` with this progress commit |
| 2026-12-09 | `de90e6b` | Record CI run #1 failure and remediation in project progress | `main` | Committed; 1 file, 94 insertions, 23 deletions; records the push, run #1 failure and confirmed causes, CI fix `182fc63`, and clean-CI simulation; pushed to `origin/main` |
| 2026-12-10 | `aaa955f` | Add Debian packaging and CI/CD release workflows | `main` | Committed; 17 files, 846 insertions, 26 deletions; adds `packaging/debian/` two-package `dpkg-deb` recipe, `package-deb` CI job, tag-only draft-release workflow, and synchronized documentation; no KDF, crypto/storage, coverage-threshold, or lockfile changes; pushed to `origin/main` with this progress commit |

## Repository Note

`git log` shows the foundation commits through `28bae46`; later validation, gate-closure, documentation, and GUI-remediation commits are recorded in the Commit Log table above:

- `8fa75cc` — MasterKey constitution and Spec Kit foundation (2026-12-01).
- `a6937bc` — Context7 MCP configuration and initial agent instructions (2026-12-02).
- `5adc730` — Persistent project documentation and AGENTS.md filename correction
  (2026-12-02).
- `8b0ea78` — Documentation commit-hash progress update (2026-12-02).
- `ebc8ab7` — Feature 001 two-secret password generation specification (2026-12-02).
- `e538684` — Progress record for Feature 001 (2026-12-02).
- `107bbe4` — Threat model and cryptographic architecture (2026-12-02).
- `0dc5995` — Approve D-01 to D-10 and resolve verification model (2026-12-03).
- `1105c86` — Record the architecture approval commit in project progress (2026-12-03).
- `29f1d65` — Synchronize project progress with committed history (2026-12-03).
- `68b3b3c` — Update project progress (2026-12-03).
- `704087f` — Add generation and vault/backup specifications (2026-12-03).
- `9e72071` — Update project progress (2026-12-03).
- `c71e127` — Add Phase 2 repository documentation and Feature 001 planning artifacts
  (2026-12-03).
- `08ea0af` — Update project progress (2026-12-03).
- `ccf2146` — Add Feature 001 two-secret password generation core (2026-12-03).
- `28bae46` — Approved project progress (2026-12-03).

Commit `5adc730` includes all four persistent documentation files and removes the
malformed `AGENTS.md ` path. Git tracks exactly one file named `AGENTS.md`, and all 11
sections, including the Context7 policy, remain intact.

Commit `ebc8ab7` adds the Feature 001 specification and its quality checklist. Five
clarifications were resolved: standalone verification record, basic policy scope,
case-insensitive identifier normalization, a 12-character passphrase minimum with a
weak-choice warning (later refined to 12–1024 code points), and verification record
embedded in the keyfile.

Commit `e538684` records the Feature 001 specification commit in this progress file.

Commit `107bbe4` adds the formal threat model and cryptographic architecture under
`docs/`. Both documents were approved by the project owner on 2026-12-03; independent
security review remains recommended.

On 2026-12-02 the project owner approved architecture decisions D-01 to D-10 and directed
resolution of the `PROJECT_SPEC.md` verification-model conflict. `PROJECT_SPEC.md` now
defines embedded keyfile verification in Section 5.4 and records the approved decisions in
Section 10. The cryptographic architecture records the approvals and the resolved conflict.
Commit `0dc5995` records these updates on 2026-12-03, and commits `1105c86` and `29f1d65`
synchronize this progress file. Commits `68b3b3c`, `704087f`, and `9e72071` record the
generation and vault/backup specifications and further synchronize this progress file on
2026-12-03. Commit `c71e127` records the required root documents and the Feature 001 planning
artifacts listed in Phase 2.

Progress updates are committed only after explicit project-owner approval, and commit
hashes are recorded only after confirmation.

## Current Position and Next Action

- Phase 4 (Desktop Application) Step 4/5 remediation/tests are committed as `cb6faff`,
  `0d99728`, `7f124f8`, `84261b0`, `92f56d0`, and `ce646b7` (`main`). GUI boundary/typing
  cleanup + content-version taxonomy alignment + test fixes landed; core mypy errors (22)
  resolved; offscreen GUI tests and focused vault storage/content tests added; minor
  non-security cleanup (generic StorageError message, MainWindow copy handler); targeted
  GUI/content/storage coverage tests added; GUI error mapping now honors
  `MasterKeyError.user_message` and keyfile-export directory failures map to `StorageError`.
  Step 5 dependency work is committed as `9f3bcd3`: `cryptography>=50.0.0,<51` (`50.0.2`),
  dev `pytest>=9.0.3,<10` (`9.2.0`), and hash-checked `requirements.txt` /
  `requirements-dev.txt`; the five prior pip-audit advisories are cleared. Step 5 code-quality
  work is committed as `39a586f`: repository-wide `ruff format`, safe `ruff check --fix` on
  `src`/`tests`, and the retained `B009` autofix in `src/masterkey/crypto/kdf.py` guarded by a
  targeted `# type: ignore[attr-defined]`; `ruff format --check .` is clean across `207` files
  and `ruff check src tests` was at `156` errors (`115` `src` / `41` `tests`). Step 5
  branch-coverage work is committed as `0407152` (4 test modules, 64 tests): `100%` line and
  branch coverage across `crypto/`, `policy/`, `keyfile/`, `generation/`, `vault/`, and
  `backup/`, overall `97.50%` vs the unchanged `90%` gate, and T043 timing
  `total_seconds=0.2324` (repeat `0.2588`) with KDF parameters unchanged. Step 5
  lint/format remediation is committed as `ffb9545` (60 files): `ruff check src tests` now
  reports 0 errors and `ruff format --check .` is clean across `207` files; re-measured
  coverage is `97.83%` overall with `100%` line/branch for all six target packages.
  Isolated `.venv` (CPython 3.12.16/Unicode 15.0.0): compileall PASS, mypy PASS
  (`0 issues in 72 source files`), `pip-audit` PASS (`0` known vulnerabilities), pytest PASS
  (`490 passed`, with the documented pre-existing probabilistic flake observed once and
  passing on rerun/isolation). GUI runtime/UX validation on a real display is not complete.
- Phase 3 remains blocked for authoritative validation: Feature 001 and Feature 002 are
  implemented and offline-validated, but environment/tooling blockers remain open.
- Phase 1 Step 4 documentation item is resolved: the temporary Sync Impact Report was removed
  from the constitution on 2026-12-06 (the governance text still requires a report for future
  amendments).
- The constitution and all required repository documents exist: `README.md`, `LICENSE`,
  `SECURITY.md`, `CONTRIBUTING.md`, `AGENTS.md`, `PROJECT_SPEC.md`, `PROJECT_PROGRESS.md`,
  `AI_WORKFLOW.md`, and `CHANGELOG.md`.
- `HEAD` was `318f0c9` at the start of Step 7; `aaa955f` adds Debian packaging and CI/CD
  workflows, and this progress record follows on `main`. Both are pushed to `origin/main`.
- Phase 5 Step 7 is complete: the `packaging/debian/` recipe, the `package-deb` CI job, and
  the tag-only draft-release workflow are committed as `aaa955f`. Remaining Phase 5 work
  (installation testing, signed releases, release validation) is not started.
- Phase 5 Step 9 checks are recorded: isolated `.deb` install/verify/remove and wheel/sdist
  build/install passed. Signing and release publication remain blocked on project-owner key or
  identity provisioning; no release, signature, or tag exists.
- Phase 5 Step 10 adds the release checksum and GPG signing tooling: `scripts/release-sign.sh`,
  five temporary-`GNUPGHOME` tests, an optional signed path in the release workflow, and user
  verification documentation. Local validation passes (`512 passed`). The tooling is not yet
  committed, no project key or keyring is present, and no real release signature has been
  produced.
- Feature 001: T003, T043 timing, T055 sync, and T056 full validation are recorded as
  complete. T003 is complete because `requirements-dev.txt` pins `setuptools==84.2.1` with
  hashes and GitHub Actions run #2 passed the clean-CI `--require-hashes` install.
- Feature 002: T001–T065 complete; T064 recorded on 2026-12-06 with `100%` line and branch coverage for `vault/` and `backup/`, 490 passing tests, and the automated quickstart equivalents. Feature 002 quickstart §3-8 manual checks remain noted. FR-026 lock-scope remediation is complete (`3cd9605`).
- Feature 003: spec/plan/research/data-model/tasks/checklist/contracts artifacts exist under
  `specs/003-desktop-application/`; GUI scaffolding code exists under `src/masterkey/gui/`
  (runtime-unvalidated). Further implementation/validation requires explicit owner direction.
- Open blocker: Gate 2 independent cryptographic/source-code security review sign-off before
  real-world credential use. Gate 1 is complete: GitHub Actions run #2 passed on `de90e6b`,
  satisfying the clean-CI `--require-hashes` evidence, and T003 is recorded complete.
  System Python is CPython 3.14.4 / Unicode 16.0.0 (mismatch); isolated `./.venv` provides
  CPython 3.12.16 / Unicode 15.0.0 for local validation. Coverage is `97.63%`, above the
  unchanged `90%` fail-under, with `100%` line/branch coverage for all six target packages.
  Ruff lint debt is resolved. The pip-audit advisories are resolved by the `cryptography
  50.0.2` / `pytest 9.2.0` upgrade; the pip/setuptools bootstrap is pinned
  (`setuptools==84.2.1`), and clean-CI `--require-hashes` evidence is satisfied by run #2. The
  detect-secrets baseline is audited (Option A1) and CI fails on unreviewed findings or
  unaudited entries. Real-display GUI runtime/UX was confirmed by the user on 2026-12-09.
  Independent cryptographic and source-code security review remains pending before
  real-world credential use.
- Offline evidence: Feature 001 164 passed/0 failed/22 skipped; Feature 002 296
  passed/0 failed/88 skipped; 47 Feature 001 vectors and 13 Feature 002 vectors cross-validated;
  `compileall` clean.
- The feature branches have not been created; the branching decision is pending.
- Next action (pending owner approval): begin Phase 4 Step 3 implementation only for the
  approved Feature 003 MVP slice, or run blocked validation in the approved environment first.
- No commit or push may occur without the exact approval phrases in `AGENTS.md`.

## Rules for Updating This File

- Update after every successfully validated task.
- Never mark a task completed without validation.
- Never record a commit hash without confirming it.
- Record the current phase, step, branch, validation result, and latest commit.
- Keep this file as the primary source of development progress and recovery.
