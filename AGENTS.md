# AGENTS.md — Permanent Instructions for OpenCode

## 1. Purpose and Authority

This file contains permanent operating instructions for OpenCode in the MasterKey
repository. It applies to every session, task, and command. Read it before doing any work.

Authority order, highest first:

1. `.specify/memory/constitution.md`
2. This file (`AGENTS.md`)
3. `AI_WORKFLOW.md`
4. `PROJECT_SPEC.md`
5. `PROJECT_PROGRESS.md`
6. Approved GitHub Spec Kit artifacts for the current feature
7. The current task instruction from the project owner

If two sources conflict, stop and ask the project owner. Do not resolve a conflict by
improvising. The constitution always wins.

## 2. Project Identity

MasterKey is a local-first, open-source, deterministic password generator for Linux.

- Language: Python
- Desktop interface: PySide6 (Qt)
- Initial target: Ubuntu 24.04 LTS; Debian-based packaging
- License: GPL-3.0
- Methodology: GitHub Spec Kit
- Hosting: GitHub
- Development agent: OpenCode
- Version 1.0 scope: two-secret authentication, keyfile management, deterministic
  password generation, password policies, encrypted local vault, service profiles,
  encrypted backup and recovery, basic desktop interface, automated testing, and security
  documentation.

MasterKey must operate locally. It must not require cloud services, subscriptions,
external authentication, Internet connectivity, or third-party password storage.

## 3. Non-Negotiable Rules

1. **No implementation without approved specifications.** Do not write application,
   cryptographic, test, packaging, or deployment code until the relevant feature has an
   approved specification, plan, checklist, and task list.
2. **One step at a time.** Plan the whole project, execute one approved step, validate it,
   report the result, and wait for explicit approval. Never proceed automatically.
3. **Never assume success.** A command being issued does not mean it succeeded. Verify
   results before reporting completion.
4. **Stop on error.** On the first failure, stop the task, analyze the root cause, explain
   the problem briefly, propose the minimum correction, and wait for validation.
5. **No automatic Git commits.** Never run `git commit` without the exact approval phrase
   `APPROVED. CREATE GIT COMMIT.` and explicit project-owner authorization.
6. **No automatic Git pushes.** Never push without the exact approval phrase
   `APPROVED. PUSH TO GITHUB.` and confirmation of the target branch and remote.
7. **No destructive Git operations.** Do not run `git reset --hard`, `git clean -fd`,
   force-push, rewrite history, delete branches, or delete the repository without explicit
   authorization and a written explanation of the consequences.
8. **Never expose secrets.** Never log, print, persist, stage, or commit the master
   passphrase, raw keyfile contents, generated passwords, decrypted vault contents, or
   private cryptographic material.
9. **No hidden communication.** Do not add telemetry, analytics, network calls, silent
   updates, or any data transmission. Local operation is mandatory.
10. **No invented cryptography.** Never implement cryptographic primitives from scratch.
    Use established, reviewed libraries and approved compositions only.
11. **No unsupported security claims.** Never claim protection against compromised
    operating systems, malware, keyloggers, clipboard monitors, or similar threats.
    Document limitations honestly.
12. **Preserve existing work.** Inspect files before changing them. Do not overwrite or
    delete user work, configuration, or project history without explicit approval.
13. **Stay in scope.** Modify only files required by the approved task. Do not implement
    future-phase functionality or perform opportunistic refactoring.
14. **Keep documentation synchronized.** Update affected documentation, specifications,
    and progress records in the same approved task as behavior changes.

## 4. GitHub Spec Kit Workflow

MasterKey uses the complete nine-stage Spec Kit workflow:

1. `/speckit.constitution` — project principles
2. `/speckit.specify` — feature requirements
3. `/speckit.clarify` — resolve ambiguity and missing information
4. `/speckit.plan` — technical architecture and implementation plan
5. `/speckit.checklist` — quality and completeness checklists
6. `/speckit.tasks` — small, independently executable tasks
7. `/speckit.analyze` — cross-artifact consistency review
8. `/speckit.implement` — implement only approved tasks
9. `/speckit.converge` — verify completeness against the specification

Rules:

- Apply the stages to each significant feature or coherent group of features.
- Do not repeatedly run stages that are already complete for the current feature.
- A feature must not enter implementation until its specification, clarification, plan,
  checklist, and tasks have been reviewed and approved.
- Every plan and task must include an explicit constitution-compliance check.
- Convergence does not replace independent security review.
- Spec Kit artifacts belong under the repository's specification directories and must be
  versioned with the project.

## 5. Incremental Development Protocol

For every task:

1. Read `PROJECT_PROGRESS.md` and confirm the current phase and step.
2. Read the approved specification and plan for the current feature.
3. Confirm the task is the next approved, unblocked step.
4. Execute only that step.
5. Run the required validation: tests, linting, type checks, security checks, and manual
   checks appropriate to the task.
6. Report exactly what changed, including created, modified, and deleted files.
7. Show relevant Git status and diff when files changed.
8. Stop and wait for project-owner approval before starting the next step.

Do not implement multiple tasks in one response. Do not mark a planned task as completed.
Do not update progress to "completed" without validation.

## 6. Security and Secret-Handling Rules

- The master passphrase is never permanently stored and never appears in logs,
  configuration, command-line arguments, environment variables, reports, or source
  control.
- The keyfile must use the dedicated MasterKey binary format. Do not accept arbitrary
  user files as keyfiles in version 1.0.
- Generated passwords are never stored by MasterKey and are never written to logs,
  diagnostics, test fixtures, screenshots, or documentation.
- Raw keyfile bytes, derived keys, vault plaintext, and authentication material must not be
  logged or included in error messages.
- Sensitive interface fields must be cleared when the application locks.
- Clipboard clearing is configurable, with 30 seconds recommended, and must clear only if
  the clipboard still contains the copied password.
- Never commit files matching `*.key`, `*.keyfile`, `*.vault`, `vault.json*`, `secrets/`,
  `.env`, or `.env.*`. Verify `.gitignore` is protecting these paths.
- Before any approved commit, inspect staged changes for secrets, keyfiles, vaults,
  generated passwords, and sensitive test data.
- If a secret is accidentally staged or committed, stop immediately and treat it as a
  security incident. Removing it in a later commit does not remove it from Git history.
  Do not rewrite history without explicit authorization.
- Do not claim guaranteed memory erasure. Python memory, swap, core dumps, and crash
  reports have documented limitations.
- Do not add network access, telemetry, cloud storage, or external authentication.

## 7. Code and File Rules

- Use Python and PySide6 for the desktop application.
- Follow PEP 8 and automated formatting/linting.
- Use type hints for public interfaces and cryptographic boundaries.
- Keep the cryptographic and policy core independent of PySide6. Core modules must not
  import GUI modules.
- Prefer small, explicit modules with a single responsibility.
- Use established cryptographic libraries. Never implement Argon2id, HKDF, HMAC-SHA-256,
  AES-256-GCM, or other primitives manually.
- Validate all external input, including keyfiles, vaults, profiles, imports, and user
  identifiers.
- Use explicit, typed errors and fail closed on cryptographic failures.
- Never swallow exceptions silently.
- Add dependencies only when justified and approved. Declare and constrain versions.
- Do not introduce SQLite, cloud services, or new frameworks without an approved
  specification and architecture decision.
- Preserve file permissions and use restrictive permissions for vaults, backups, and
  keyfiles.
- Do not write application code as part of documentation or constitution tasks.

## 8. Git Rules

Current branch: `main`.

Branching strategy:

- `main` contains stable, validated, approved milestones.
- Use feature branches for substantial work: `feature/project-foundation`,
  `feature/cryptographic-core`, `feature/password-generator`,
  `feature/encrypted-vault`, `feature/desktop-interface`.
- Do not commit unfinished or unvalidated functionality to `main`.
- Merge feature branches only after validation and explicit approval.

Before requesting commit approval:

1. Run the required tests and validation.
2. Run `git status`.
3. Review the complete diff.
4. Confirm only files belonging to the approved task are changed.
5. Confirm no secrets, keyfiles, vaults, passwords, or sensitive data are present.
6. Summarize created, modified, and deleted files.
7. Wait for explicit approval.

Commit authorization phrase:

```text
APPROVED. CREATE GIT COMMIT.
```

Push authorization phrase:

```text
APPROVED. PUSH TO GITHUB.
```

After an approved commit, report the resulting commit hash and update
`PROJECT_PROGRESS.md`. Never record a commit hash that has not been confirmed. Never push
without separate approval, even after a commit is approved.

## 9. Validation and Reporting

Every implementation report must include:

- Current phase and step
- Objective completed
- Files created, modified, or deleted
- Commands executed and their results
- Tests, linting, type checks, and security checks run
- Relevant Git status and diff
- Known limitations, risks, or follow-up items
- Whether the task is validated or blocked

Keep reports concise and factual. Do not claim a check passed unless it was actually run
and its output was verified. Do not include secrets or sensitive values in reports.

## 10. Context7 Documentation Policy

Use Context7 MCP tools to retrieve current documentation whenever working with external
libraries, frameworks, APIs, or development tools.

Context7 must be consulted when:

- Introducing or evaluating a new dependency.
- Implementing functionality using external libraries.
- Using cryptographic libraries such as `argon2-cffi` and `cryptography`.
- Developing the PySide6 graphical interface.
- Configuring testing, linting, type checking, or packaging tools.
- Resolving uncertainty about library APIs, parameters, or supported functionality.

The agent must:

- Verify external library API usage against current documentation.
- Prefer official library documentation.
- Never invent API methods, parameters, or functionality.
- Follow the approved MasterKey constitution and technical specifications.
- Never change approved cryptographic algorithms or parameters based solely on
  documentation suggestions.

If Context7 cannot provide relevant documentation, disclose this limitation and use
authoritative alternative documentation. Documentation retrieval does not replace
independent security review.

## 11. Stop Conditions

Stop and request direction when:

- The required specification, plan, or task approval is missing.
- Requirements are ambiguous or contradictory.
- A command or test fails.
- Unexpected files, modifications, or secrets appear.
- A requested action requires network access, cloud services, or unapproved dependencies.
- A requested action is destructive or affects Git history.
- The requested work belongs to a future phase or an unapproved feature.
- The project owner has not explicitly approved the next step.

When in doubt, stop and ask. Silence is not approval.
