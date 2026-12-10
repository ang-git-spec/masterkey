# Contributing to MasterKey

MasterKey is a local-first, deterministic password generator and encrypted vault for Linux.
Because it handles cryptographic secrets, contributions follow an approval-gated,
specification-first process.

## Project status

Phase 5 — Testing and Distribution. The project is a pre-release source distribution at package
version `0.1.0`. Features 001 (two-secret password generation), 002 (encrypted vault, backup,
restore, and recovery), and 003 (PySide6 desktop interface) are implemented. Gate 1 (CI
evidence) and Gate 2 (independent cryptographic and source-code security review) are complete;
findings are remediated or formally accepted and recorded in
[PROJECT_PROGRESS.md](PROJECT_PROGRESS.md). There is no signed release, Debian package, or PyPI
publication.

## Before you start

1. Read [AGENTS.md](AGENTS.md), [AI_WORKFLOW.md](AI_WORKFLOW.md), and the project
   [constitution](.specify/memory/constitution.md).
2. Read [PROJECT_SPEC.md](PROJECT_SPEC.md) and [PROJECT_PROGRESS.md](PROJECT_PROGRESS.md) to
   confirm the current phase and approved scope.
3. Confirm the change belongs to an approved feature. Do not implement future-phase
   functionality or refactor outside the approved task.

The authority order is: constitution, `AGENTS.md`, `AI_WORKFLOW.md`, `PROJECT_SPEC.md`,
`PROJECT_PROGRESS.md`, approved Spec Kit artifacts, then the current task instruction. If two
sources conflict, stop and ask the project owner.

## Specification-first workflow

Significant features use the nine-stage GitHub Spec Kit workflow:

1. `/speckit.constitution`
2. `/speckit.specify`
3. `/speckit.clarify`
4. `/speckit.plan`
5. `/speckit.checklist`
6. `/speckit.tasks`
7. `/speckit.analyze`
8. `/speckit.implement`
9. `/speckit.converge`

A feature does not enter implementation until its specification, clarification, plan,
checklist, and tasks are reviewed and approved. Execute one approved task at a time, validate
it, report the result, and wait for explicit approval before continuing.

## Development environment

The approved environment is CPython `3.12.x` (validated on 3.12.16) with Unicode `15.0.0`
tables on Linux. From the repository root:

```bash
python3.12 -m venv .venv
./.venv/bin/python -m pip install --require-hashes -r requirements-dev.txt
./.venv/bin/python -m pip install --no-deps --no-build-isolation -e .
```

- Never bypass `--require-hashes`, edit the generated lock files by hand, or install unpinned
  packages into the approved environment.
- PySide6 is not in the lock files. Install it separately to run the desktop application or the
  local GUI tests. CI omits the GUI from Mypy and coverage for that reason.
- Do not modify `pyproject.toml` coverage thresholds, Argon2id parameters,
  cryptographic/storage invariants, or `requirements*.txt` as part of an unrelated change.
- Do not add network calls, telemetry, analytics, cloud storage, silent updates, a database, or
  new frameworks without an approved specification and architecture decision.
- Never implement a cryptographic primitive from scratch.
- Debian packaging metadata lives in `packaging/debian/`; keep it synchronized with dependency
  and file-layout changes and rebuild the packages when either changes.

Full setup, storage, upgrade, and troubleshooting detail is in
[docs/installation.md](docs/installation.md). Build and packaging detail is in
[docs/build.md](docs/build.md).

## Approval gates

- Do not run `git commit` without the exact approval phrase `APPROVED. CREATE GIT COMMIT.` and
  explicit project-owner authorization.
- Do not push without `APPROVED. PUSH TO GITHUB.` and confirmation of the branch and remote.
- Do not run destructive Git operations, rewrite history, force-push, or delete branches
  without explicit authorization and a written explanation of the consequences.
- Do not mark a task complete or update progress to "completed" without validation.

## Coding standards

- Use Python and PySide6 for the desktop application.
- Follow PEP 8; format and lint with the configured tooling (Ruff).
- Use type hints for public interfaces and cryptographic boundaries.
- Keep the cryptographic and policy core independent of PySide6. Core modules must not import
  GUI modules.
- Document every exported public API with a docstring stating parameters, return values, raised
  exceptions, and security-relevant preconditions.
- Use established, reviewed cryptographic libraries. Never implement cryptographic primitives
  from scratch.
- Validate all external input, use explicit typed errors, fail closed, and never swallow
  exceptions silently.
- Add dependencies only when justified, minimal, maintained, GPL-3.0 compatible, and approved.
  Pin or constrain versions through lock files.
- Do not introduce SQLite, cloud services, telemetry, or new frameworks without an approved
  specification and architecture decision.
- Preserve local-only operation. No secret may be logged, printed, persisted, or written to a
  command line, environment variable, diagnostic, or report.

## Secret handling

- Never commit or log a master passphrase, raw keyfile contents, derived keys, vault plaintext,
  backup contents, generated passwords, or private cryptographic material.
- Use synthetic, clearly marked non-secret fixtures in tests, examples, and screenshots.
- Keep `*.key`, `*.keyfile`, `*.vault`, `*.mkvault`, `*.mkbackup`, `vault.json*`, `secrets/`,
  `.env`, and `.env.*` out of version control. Keep vault, backup, lock, and marker files out of
  the repository entirely.
- If a secret is staged or committed, stop and treat it as a security incident. Removing it in
  a later commit does not remove it from Git history. Do not rewrite history without explicit
  authorization.
- Before requesting a commit, inspect staged changes for secrets, keyfiles, vaults, backups,
  markers, lock files, coverage data, and sensitive test data.
- Sensitive interface fields must be cleared when the application locks or exits. Clipboard
  clearing must only clear the value that MasterKey copied.

## Testing

- Test-first is mandatory for cryptographic work. Approved vectors must exist before the
  implementation they validate.
- Project-wide line coverage must be at least 90 percent, with 100 percent line and branch
  coverage for the cryptographic core (`crypto`, `policy`, `keyfile`, `generation`) and for
  `vault` and `backup` (or documented, justified exclusions).
- Tests must not use the network, real user data, real vaults, real keyfiles, or the user's home
  directory.
- Do not weaken warning filters or strict pytest options to make a test pass.
- Packaging changes must also build and inspect both packages:
  `./packaging/debian/build-deb.sh --output-dir /tmp/opencode/masterkey-deb`.
- Run the full validation suite before requesting approval:

  ```bash
  ./.venv/bin/python -m compileall -q src tests
  ./.venv/bin/mypy src
  ./.venv/bin/pip-audit --requirement requirements.txt --requirement requirements-dev.txt
  QT_QPA_PLATFORM=offscreen PYTHONPATH=src ./.venv/bin/pytest -q
  ./.venv/bin/ruff check src tests
  ./.venv/bin/ruff format --check .
  ```

- Also run the secret scan in CI-equivalent form (`detect-secrets-hook --baseline
  .secrets.baseline --exclude-files '^\.secrets\.baseline$' $(git ls-files)`). Baseline
  refreshes must be reviewed; a line-number shift is the only expected diff.
- Report the exact commands and results. A command being issued is not evidence that it
  succeeded.

## Documentation

- Update affected documentation, specifications, and progress records in the same task as any
  behavior change. Stale documentation is a defect.
- Keep the repository entry points current: [README.md](README.md),
  [docs/installation.md](docs/installation.md), [docs/build.md](docs/build.md),
  [SECURITY.md](SECURITY.md), and this file.
- Security claims must be scoped, evidence-based, and explicit about limitations. Do not claim
  guaranteed memory erasure, global nonce uniqueness, authenticated rollback protection,
  clipboard protection, or protection from a compromised operating system.
- Do not write application code as part of a documentation, constitution, or specification
  task, and do not record a commit hash that has not been confirmed.

## License

By contributing, you agree that your contributions are licensed under the GNU General Public
License, version 3 only. See [LICENSE](LICENSE). Source files must be compatible with GPL-3.0,
and contributions must not add a conflicting license or a dependency whose terms are
incompatible with GPL-3.0.
