# AI_WORKFLOW.md — MasterKey Development and Approval Workflow

**Status**: Active
**Last updated**: 2026-12-02

This document defines how MasterKey is developed with AI assistance. It covers incremental
development, checkpoint validation, human approval gates, and Git operations. It is
subordinate to `.specify/memory/constitution.md`.

## 1. Roles and Responsibilities

### Project Owner (Human)

- Approves each development step.
- Reviews changes and validation results.
- Authorizes commits, merges, and GitHub pushes.
- Retains complete control over repository history.
- Decides when a phase is complete.

### Planning Coordinator (optional AI role)

- Analyzes requirements and maintains the roadmap.
- Prepares focused implementation prompts.
- Reviews execution reports and Git diffs.
- Identifies risks, missing requirements, and inconsistencies.
- Recommends readiness but does not approve on the owner's behalf.

### OpenCode (Implementation Agent)

- Reads the approved specifications and permanent instructions.
- Creates and modifies only approved files.
- Implements code, tests, and documentation.
- Runs tests and validation.
- Reports exact changes and results.
- Performs Git operations only after explicit authorization.
- Stops on errors and waits for direction.

## 2. Fundamental Principle

```text
PLAN THE WHOLE PROJECT.
EXECUTE ONE STEP.
VALIDATE.
WAIT FOR APPROVAL.
THEN CONTINUE.
```

The complete project is planned up front. Individual responses must remain small, focused,
and actionable. One development task per response. No automatic progression.

## 3. Development Loop

For every task:

1. **Identify the current position.** Read `PROJECT_PROGRESS.md` and confirm the current
   phase, step, branch, and last validated state.
2. **Verify prerequisites.** Confirm the feature has an approved specification, plan,
   checklist, and task list.
3. **Confirm scope.** State the single objective for this step. Do not expand it.
4. **Execute only that step.** Modify only relevant files.
5. **Validate.** Run tests, linting, type checks, security checks, and manual checks
   appropriate to the task.
6. **Inspect the repository.** Run `git status` and review the diff.
7. **Report.** Summarize created, modified, and deleted files; command results; validation
   outcomes; and any risks or blockers.
8. **Stop.** Wait for the project owner's review and explicit approval.

Never assume a command succeeded because it was issued. Verify its output.

## 4. GitHub Spec Kit Stages

Each significant feature or coherent group of features must use the nine Spec Kit stages:

1. Constitution
2. Specify
3. Clarify
4. Plan
5. Checklist
6. Tasks
7. Analyze
8. Implement
9. Converge

Rules:

- Specification, clarification, plan, checklist, and tasks must be reviewed and approved
  before implementation.
- Analyze must be used to check consistency between specification, plan, and tasks before
  implementation when the feature warrants it.
- Converge verifies implementation completeness but does not replace independent security
  review.
- Do not repeat completed stages unnecessarily.
- Every artifact must be traceable to a feature and its approved tasks.

## 5. Approval Gates

| Gate | Required before | Approver | Evidence required |
|---|---|---|---|
| G1 | Planning starts | Project owner | Approved feature specification |
| G2 | Task generation | Project owner | Approved plan and clarifications |
| G3 | Implementation starts | Project owner | Approved checklist and task list |
| G4 | Commit is requested | Project owner | Passing validation, Git status, and diff |
| G5 | Commit is created | Project owner | Exact phrase `APPROVED. CREATE GIT COMMIT.` |
| G6 | Push occurs | Project owner | Exact phrase `APPROVED. PUSH TO GITHUB.` and verified remote |
| G7 | Release is published | Project owner | Complete tests, security review, packaging validation |

Silence, ambiguity, or a general instruction to continue is not approval for a specific
gate. Approval applies only to the step under review.

## 6. Checkpoint Validation

A checkpoint is complete only when all applicable conditions are met:

- The approved scope is implemented.
- No unrelated files were changed.
- Tests pass.
- Linting passes.
- Type checking passes.
- Security checks pass.
- Documentation is updated.
- Git status and diff have been reviewed.
- The project owner has approved the result.

Validation must be based on actual command output, not assumptions. If a check cannot be
run, report why and do not claim it passed.

## 7. Task Report Format

Use this structure for implementation reports, omitting sections that do not apply:

```text
Current phase:
Step:
Objective:
Changes:
  - Created:
  - Modified:
  - Deleted:
Validation:
  - Commands:
  - Tests:
  - Linting:
  - Type checks:
  - Security checks:
Git status:
Risks / limitations:
Blocked by:
Waiting for approval:
```

Keep reports concise. Include only relevant diff excerpts or file summaries. Never include
secrets, keyfile bytes, vault plaintext, generated passwords, or sensitive diagnostic data.

## 8. Git Workflow

### 8.1 Branch Strategy

- `main` contains stable, validated, approved milestones.
- Substantial work uses feature branches:
  - `feature/project-foundation`
  - `feature/cryptographic-core`
  - `feature/password-generator`
  - `feature/encrypted-vault`
  - `feature/desktop-interface`
- Small initial setup tasks may be committed directly to `main` only with explicit owner
  approval.
- Do not commit unfinished or unvalidated functionality to `main`.
- Merge only after validation and explicit approval.

### 8.2 Before Requesting Commit Approval

1. Run the required tests and validation.
2. Run `git status`.
3. Review the complete diff, including untracked files.
4. Confirm only files belonging to the approved task are present.
5. Verify no secrets, keyfiles, vaults, generated passwords, or sensitive test data are
   staged or untracked.
6. Verify `.gitignore` protections are working.
7. Summarize created, modified, and deleted files.
8. Wait for explicit approval.

### 8.3 Commit Authorization

Required phrase:

```text
APPROVED. CREATE GIT COMMIT.
```

Only then may OpenCode:

1. Stage only the approved files.
2. Verify the staged diff.
3. Create one descriptive commit for the approved task.
4. Report the commit hash.
5. Update `PROJECT_PROGRESS.md` with the task, hash, branch, and validation result.

Unrelated modifications must never be included in the commit. If unexpected files appear,
stop and request clarification.

### 8.4 Push Authorization

Required phrase:

```text
APPROVED. PUSH TO GITHUB.
```

Before pushing, verify:

- The current branch.
- The commit to be pushed.
- The configured remote and destination.
- That no sensitive information is included.
- That the project owner knows exactly which changes will be published.

Never push automatically after a commit. Commit approval is not push approval.

### 8.5 Destructive Operations

The following require explicit authorization and an explanation of consequences:

- `git reset --hard`
- `git clean -fd`
- Force pushes
- History rewriting
- Branch deletion
- Repository deletion
- Overwriting existing project files

Preserve existing work whenever possible. Never use destructive commands to hide or
shortcut an error.

## 9. Secret and Sensitive-Data Protocol

- Never commit the master passphrase, raw keyfiles, generated passwords, vaults, decrypted
  vault contents, or private test data.
- Never log, print, or include secrets in reports, diffs, screenshots, or documentation.
- Verify `.gitignore` covers `*.key`, `*.keyfile`, `*.vault`, `vault.json*`, `secrets/`,
  `.env`, and `.env.*`.
- Check staged changes before every approved commit.
- If a secret is accidentally staged or committed, stop immediately and treat it as a
  security incident. Removing it in a later commit does not remove it from Git history.
  Do not rewrite history without explicit authorization.
- Use only fictitious data in examples and tests.

## 10. Error Protocol

When a command or test fails:

1. Stop the current task.
2. Analyze the error and identify the probable root cause.
3. Explain the problem briefly.
4. Provide the minimum necessary correction.
5. Wait for the user to execute or approve it.
6. Validate the result.
7. Resume only after successful validation.

Do not regenerate the entire plan. Do not introduce new tasks while resolving an existing
error. If a Git operation fails, do not attempt destructive recovery automatically.

## 11. Progress and Continuity

After every successfully validated task:

- Update `PROJECT_PROGRESS.md`.
- Record the completed task and current phase/step.
- Record the current branch.
- Record the latest successful validation.
- Record the latest confirmed commit hash, if any.

After every confirmed commit:

- Record the commit hash.
- Record the branch.
- Record the task associated with the commit.
- Confirm that the working tree state matches expectations.

This ensures development can resume safely after interruptions or across AI sessions.

## 12. Response Discipline

- One development task per response.
- One focused set of commands when commands are needed.
- One validation procedure per task.
- No instructions for subsequent tasks until approval.
- No repetition of the complete roadmap.
- No unnecessary technical explanations.
- No large code blocks unless required by the current task.
- Token optimization must never compromise security, correctness, or testing.

## 13. Definition of Done

A task is done when:

- The approved scope is implemented.
- Relevant tests, linting, type checks, and security checks pass.
- Documentation and progress records are updated.
- Git status and diff have been reviewed.
- No secrets or unrelated changes are present.
- The project owner has reviewed and approved the result.
- A commit is created only if separately authorized.
- A push occurs only if separately authorized.

## 14. Final Rule

No automatic progression. No automatic approval. No automatic commits. No automatic
pushes. Human control over every development stage and every Git operation is mandatory.
