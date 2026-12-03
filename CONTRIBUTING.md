# Contributing to MasterKey

MasterKey is a local-first, deterministic password generator. Because it handles
cryptographic secrets, contributions follow an approval-gated, specification-first process.

## Before you start

1. Read [AGENTS.md](AGENTS.md), [AI_WORKFLOW.md](AI_WORKFLOW.md), and the project
   [constitution](.specify/memory/constitution.md).
2. Read [PROJECT_SPEC.md](PROJECT_SPEC.md) and [PROJECT_PROGRESS.md](PROJECT_PROGRESS.md) to
   confirm the current phase and approved scope.
3. Confirm the change belongs to an approved feature. Do not implement future-phase
   functionality or refactor outside the approved task.

The authority order is: constitution, `AGENTS.md`, `AI_WORKFLOW.md`, `PROJECT_SPEC.md`,
`PROJECT_PROGRESS.md`, approved Spec Kit artifacts, then the current task instruction. If
two sources conflict, stop and ask the project owner.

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

## Approval gates

- Do not run `git commit` without the exact approval phrase `APPROVED. CREATE GIT COMMIT.`
  and explicit project-owner authorization.
- Do not push without `APPROVED. PUSH TO GITHUB.` and confirmation of the branch and remote.
- Do not run destructive Git operations, rewrite history, force-push, or delete branches
  without explicit authorization and a written explanation of the consequences.
- Do not mark a task complete or update progress to "completed" without validation.

## Coding standards

- Use Python and PySide6 for the desktop application.
- Follow PEP 8; format and lint with the configured tooling (Ruff).
- Use type hints for public interfaces and cryptographic boundaries.
- Keep the cryptographic and policy core independent of PySide6. Core modules must not
  import GUI modules.
- Document every exported public API with a docstring stating parameters, return values,
  raised exceptions, and security-relevant preconditions.
- Use established, reviewed cryptographic libraries. Never implement cryptographic
  primitives from scratch.
- Validate all external input, use explicit typed errors, fail closed, and never swallow
  exceptions silently.
- Add dependencies only when justified, minimal, maintained, GPL-3.0 compatible, and
  approved. Pin or constrain versions through lock files.
- Do not introduce SQLite, cloud services, telemetry, or new frameworks without an approved
  specification and architecture decision.

## Secret handling

- Never commit or log a master passphrase, raw keyfile contents, derived keys, vault
  plaintext, generated passwords, or private cryptographic material.
- Use synthetic, clearly marked non-secret fixtures in tests, examples, and screenshots.
- Keep `*.key`, `*.keyfile`, `*.vault`, `vault.json*`, `secrets/`, `.env`, and `.env.*` out
  of version control.
- If a secret is staged or committed, stop and treat it as a security incident. Removing it
  in a later commit does not remove it from Git history.
- Before requesting a commit, inspect staged changes for secrets, keyfiles, vaults, and
  sensitive test data.

## Testing

- Test-first is mandatory for cryptographic work. Approved vectors must exist before the
  implementation they validate.
- Project-wide line coverage must be at least 90 percent, with 100 percent branch coverage
  for cryptographic derivation and policy enforcement (or documented, justified
  exclusions).
- Tests must not use the network, real user data, real vaults, real keyfiles, or the user's
  home directory.
- Run the full validation suite (Pytest, Ruff, mypy strict, `pip-audit`, `detect-secrets`)
  before requesting approval.

## Documentation

Update affected documentation, specifications, and progress records in the same task as any
behavior change. Stale documentation is a defect. Security claims must be scoped,
evidence-based, and explicit about limitations.

## License

By contributing, you agree that your contributions are licensed under the GNU General Public
License, version 3. See [LICENSE](LICENSE). Source files must be compatible with GPL-3.0.
