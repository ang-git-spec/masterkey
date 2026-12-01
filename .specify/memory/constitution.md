<!--
Sync Impact Report
Version change: none → 1.0.0
Modified principles: N/A (initial ratification)
Added principles:
  - I. Security Before Convenience (NON-NEGOTIABLE)
  - II. Two-Secret Model with Explicit Verification (NON-NEGOTIABLE)
  - III. Deterministic Reproducibility and Versioned Algorithms (NON-NEGOTIABLE)
  - IV. Local-First and No Hidden Communication (NON-NEGOTIABLE)
  - V. Specification Before Implementation
  - VI. Verifiable Correctness and Test-First
  - VII. Simplicity, Minimal Dependencies, and Open Transparency
  - VIII. Incremental, Approval-Gated Development (NON-NEGOTIABLE)
Added sections:
  - Security Requirements
  - Coding Standards
  - Architectural Principles
  - Testing Requirements
  - Documentation Standards
  - Development Workflow and Quality Gates
Removed sections: none
Follow-up TODOs: none
-->

# MasterKey Constitution

MasterKey is a local-first, open-source, deterministic password generator for Linux.
It combines a user-remembered master passphrase with an independent random keyfile to
regenerate passwords deterministically from service and account profiles. This
constitution is the highest governing document for the project. Every specification,
plan, task, implementation, test, and review MUST comply with it.

## Core Principles

### I. Security Before Convenience (NON-NEGOTIABLE)

Security requirements take precedence over usability, delivery speed, and feature scope.
MasterKey MUST operate on the assumption that cryptographic mistakes are unacceptable and
MUST NOT ship a feature whose security properties are undocumented or unverified.
The project MUST NOT make unsupported security claims. In particular, MasterKey MUST
never claim protection against a compromised operating system, endpoint, browser,
keylogger, clipboard monitor, or malicious software with control of the host.
When security and convenience conflict, the project owner MUST be presented with the
trade-off and the safer option MUST be the default.

### II. Two-Secret Model with Explicit Verification (NON-NEGOTIABLE)

Password derivation MUST require both a master passphrase and an independent random
keyfile containing at least 256 bits of cryptographic randomness. Neither secret alone
MAY be sufficient to derive a password. The master passphrase MUST never be permanently
stored. The keyfile MUST use a dedicated, versioned binary format that is validated before
use, and its filename, extension, and filesystem location MUST NOT affect authentication.
The application MUST provide an explicit verification mechanism that detects an incorrect
master passphrase, incorrect keyfile, corrupted keyfile, and unsupported file format.
The model MUST NOT silently substitute biometrics, hardware tokens, or any single-secret
mechanism for the two-secret model. Biometrics and hardware security keys are out of scope
for version 1.0.

### III. Deterministic Reproducibility and Versioned Algorithms (NON-NEGOTIABLE)

For identical inputs and the same algorithm version, MasterKey MUST generate exactly the
same password. Inputs include the master passphrase, keyfile, canonical service identifier,
account identifier, password profile, and algorithm version. Every change that can affect
password derivation MUST be accompanied by an explicit algorithm or profile version change.
Cryptographic formats, KDF parameters, keyfile formats, vault formats, and generation
algorithms MUST be versioned. The design MUST preserve deterministic regeneration across
supported application versions. Compatibility MUST be proven by independent, committed test
vectors rather than by assumption.

### IV. Local-First and No Hidden Communication (NON-NEGOTIABLE)

MasterKey MUST operate fully offline for password generation, vault access, backup, and
recovery. It MUST NOT require cloud services, subscriptions, external authentication, or
Internet connectivity. It MUST NOT include telemetry, analytics, hidden network calls,
silent updates, or undisclosed data collection. Any future network capability MUST be
proposed through an approved specification and constitutional amendment before
implementation. No secret, keyfile, password, or vault content MAY be transmitted off the
device.

### V. Specification Before Implementation

No cryptographic or application code MAY be written until the relevant feature has an
approved specification, technical plan, quality checklist, and task list produced through
the GitHub Spec Kit workflow. A formal threat model and documented cryptographic design are
mandatory before cryptographic implementation begins. Ambiguities and contradictions MUST
be resolved in the specification, not improvised in code. Implementation MUST follow the
approved artifacts; deviations require an updated specification and explicit approval.

### VI. Verifiable Correctness and Test-First

Correctness MUST be demonstrated by automated tests and reproducible test vectors before a
task is considered complete. Cryptographic behavior MUST be validated against published
test vectors that are reviewed independently of the implementation. Tests MUST cover normal
operation, boundary conditions, malformed inputs, adversarial inputs, version compatibility,
and failure paths. Passing tests alone do not establish cryptographic security; independent
security review remains mandatory before the application is recommended for real-world
credentials.

### VII. Simplicity, Minimal Dependencies, and Open Transparency

The project MUST prefer the smallest design and dependency set that satisfies approved
requirements. Cryptographic primitives MUST come from established, actively maintained
libraries and MUST NOT be implemented from scratch. Unnecessary dependencies, frameworks,
abstractions, and platform complexity MUST be rejected. The complete source code,
specifications, architecture, cryptographic documentation, threat model, tests, test
vectors, build instructions, and security policy MUST remain publicly inspectable. Every
architectural exception MUST be justified in a decision record.

### VIII. Incremental, Approval-Gated Development (NON-NEGOTIABLE)

Development MUST proceed one small, independently executable task at a time. The complete
project is planned up front, but only one step may be executed before validation and
explicit project-owner approval. The agent MUST NOT automatically proceed to the next task,
MUST stop on the first error, and MUST NOT treat a planned task as completed. No Git commit
or remote push MAY occur without the project owner's explicit authorization. The project
owner retains complete control over repository history and releases.

## Security Requirements

- **Sensitive data handling.** The master passphrase, raw keyfile contents, generated
  passwords, and decrypted vault contents MUST NOT appear in logs, diagnostic reports,
  configuration files, crash reports, command-line arguments, environment variables, or
  source control. Secret values MUST NOT be written to persistent storage except where the
  approved design explicitly requires encrypted storage.
- **Cryptographic primitives.** The baseline proposal is Argon2id for passphrase-based key
  derivation, HKDF for key separation, HMAC-SHA-256 for deterministic generation, AES-256-GCM
  for vault encryption, and Python's `secrets` module for randomness. The final selection
  MUST be evaluated and documented in Phase 2. Custom cryptographic primitives and
  hand-rolled protocol constructions are prohibited.
- **Key derivation.** Argon2id parameters MUST be documented, justified, calibrated for the
  target platform, versioned, and stored alongside the data they protect. A unique salt MUST
  be used for each derivation context. Password-generation keys and vault-encryption keys
  MUST be independent and MUST NOT be reused for any other purpose.
- **Domain separation.** Every derived key and pseudorandom output MUST use explicit,
  documented domain-separation labels that include purpose and version. Labels MUST be
  treated as part of the cryptographic format.
- **Keyfile.** The keyfile MUST be generated with a cryptographically secure random source,
  contain at least 256 bits of independent randomness, include a format identifier and
  version, and be validated for length, structure, and version before use. Arbitrary user
  files MUST NOT be accepted as keyfiles in version 1.0. Keyfile export and import MUST
  preserve exact bytes.
- **Deterministic generation.** The algorithm MUST use cryptographically strong
  pseudorandom derivation, support arbitrary valid password policies, guarantee configured
  minimum and maximum character counts, and avoid modulo bias. Character selection MUST use
  rejection sampling or another formally justified unbiased method. Incompatible policies
  MUST be rejected safely and MUST NOT produce undefined output.
- **Vault.** The vault MUST use authenticated encryption, AES-256-GCM with a unique nonce
  for every encryption operation under the same key, and authentication-tag verification
  before any plaintext is consumed. The vault MUST NOT contain the master passphrase, raw
  keyfile, or generated passwords. The vault format MUST be versioned. Writes MUST use
  atomic file replacement and MUST preserve a recoverable previous state.
- **Known vault limitations.** Authenticated encryption alone does not prevent deletion,
  rollback, or replacement of an older valid vault. These limitations MUST be documented
  explicitly in the security documentation and threat model.
- **Recovery.** Recovery MUST require the master passphrase, the original keyfile, an
  encrypted vault backup, and a compatible algorithm version. The project MUST NOT claim or
  imply that recovery is possible without the required cryptographic material. Losing either
  secret MUST be treated as permanent loss of access unless a valid, approved recovery
  mechanism exists.
- **Threat model.** A formal threat model MUST be completed and approved before
  cryptographic implementation. It MUST evaluate at minimum: theft of the encrypted vault,
  theft of the keyfile alone, theft of the passphrase alone, offline brute-force attacks,
  accidental keyfile modification, malicious software, keyloggers, clipboard monitoring,
  compromised operating systems, backup theft, dependency compromise, and malicious
  application updates. It MUST state what MasterKey protects against and what it cannot.
- **Memory security.** The design MUST minimize secret exposure, avoid unnecessary copies,
  clear sensitive interface fields when locking, and avoid permanent storage. The project
  MUST document the limitations of Python memory, swap, core dumps, and crash reports. The
  project MUST NOT claim guaranteed secure memory erasure without evidence.
- **Clipboard.** Clipboard clearing MUST be configurable, with 30 seconds as the recommended
  default, and MUST clear the clipboard only if its contents still match the copied
  password. Documentation MUST describe the limitations of clipboard clearing, including
  clipboard managers and other applications that may retain copied content.
- **Session locking.** The application MUST support a configurable idle-timeout lock that
  clears decrypted secrets and sensitive interface fields from active use.
- **Filesystem permissions.** Vaults, backups, and keyfiles MUST be created with restrictive
  permissions appropriate to the user account, and permissions MUST be documented.
- **Dependency integrity.** Dependencies MUST be declared, version-constrained, and checked
  for known vulnerabilities in CI. Unreviewed dependency additions are prohibited.
- **Security review.** Before MasterKey is recommended for real-world credentials, the
  project MUST complete an independent cryptographic architecture review, independent
  source-code security review, automated security testing, dependency vulnerability checks,
  recovery testing, and a review of the complete password-generation algorithm.

## Coding Standards

- **Language and platform.** Implementation language is Python. The supported Python
  version MUST be documented and aligned with the Ubuntu 24.04 LTS target unless an approved
  decision changes it. The graphical interface uses PySide6 (Qt). Normal application use
  MUST NOT require a terminal.
- **Style.** Code MUST follow PEP 8 and be formatted and linted by automated tooling
  (for example, Ruff) configured in the repository. The formatter and linter MUST run in CI
  and MUST pass before a task is complete.
- **Typing.** Public functions, methods, and cryptographic boundaries MUST use type hints.
  Static type checking MUST cover the cryptographic core, policy engine, vault, and profile
  layers.
- **Structure.** Code MUST be organized into small modules with explicit responsibilities.
  Cryptographic core logic MUST be independent of the graphical interface and MUST NOT
  import PySide6. The GUI MAY depend on the core; the core MUST NOT depend on the GUI.
- **Interfaces.** Public APIs MUST be documented with docstrings that state parameters,
  return values, raised exceptions, and security-relevant preconditions. Secret-bearing
  values MUST use dedicated types or wrappers where practical and MUST NOT be interpolated
  into general-purpose strings.
- **Error handling.** Errors MUST be explicit, typed where practical, and handled at the
  appropriate boundary. Exceptions MUST NOT be silently swallowed. Error messages MUST NOT
  disclose secret material, derived keys, or internal cryptographic state. Cryptographic
  failures MUST fail closed.
- **Logging.** Logging MUST be structured and MUST redact or omit all sensitive values.
  Debug logging MUST NOT be used to inspect secrets. Production builds MUST NOT emit secret
  data to stdout or stderr.
- **Input validation.** All external inputs, including keyfiles, vault files, profiles,
  imports, and user-entered service identifiers, MUST be validated before use. Canonical
  forms MUST be defined and applied consistently.
- **Dependencies.** New dependencies MUST be justified, minimal, maintained, and compatible
  with GPL-3.0. Versions MUST be pinned or constrained through a lock file. Development,
  test, and runtime dependencies MUST be separated.
- **No cryptographic invention.** Cryptographic algorithms MUST NOT be implemented from
  scratch. Only reviewed library primitives and approved compositions MAY be used.
- **Constants and formats.** Magic values, domain-separation labels, version numbers, and
  format identifiers MUST be named constants defined in one authoritative location.
- **License.** Source files MUST be compatible with GPL-3.0, the project license.

## Architectural Principles

- **Layered architecture.** The system MUST separate: (1) a deterministic cryptographic
  and policy core, (2) application services for keyfile, vault, profiles, backup, and
  recovery, (3) infrastructure for filesystem and platform integration, and (4) the PySide6
  presentation layer. Dependencies MUST point inward toward the core.
- **Pure cryptographic core.** Deterministic password generation MUST be a pure function of
  explicit inputs and algorithm version. It MUST NOT depend on ambient filesystem state,
  network state, time, locale, or randomness at generation time.
- **Local-first storage.** Persistent state MUST reside in a user-controlled local
  directory. The encrypted JSON vault is the initial recommendation. SQLite MUST NOT be
  introduced without a documented requirement and approved decision.
- **Versioned formats.** Keyfiles, vaults, profiles, backups, and cryptographic parameters
  MUST carry explicit format and version identifiers. Readers MUST reject unsupported
  versions safely. Migrations MUST be explicit, tested, and reversible where feasible.
- **Atomic persistence.** Vault and backup writes MUST use temporary files, durable flushes,
  and atomic replacement. Partial writes MUST NOT destroy the last valid state.
- **Profile semantics.** Service and account identifiers MUST be normalized consistently.
  Profiles MUST include service name, canonical domain, account identifier, password length,
  character requirements, allowed characters, excluded characters, profile version, and
  algorithm version. Any change affecting derivation MUST produce a warning and a new
  profile version. Historical profile snapshots MUST be preserved.
- **Backup and recovery.** The architecture MUST support encrypted vault export and import,
  keyfile export, keyfile backup verification, recovery testing, and migration to another
  computer, subject to the two-secret recovery requirements.
- **Platform scope.** Version 1.0 targets Ubuntu 24.04 LTS and Debian-based packaging.
  AppImage, Flatpak, cloud synchronization, multiple-device synchronization, biometrics,
  hardware security keys, and complex profile sharing are out of scope until after 1.0.
- **Decision records.** Significant architectural choices, deviations from this
  constitution, and cryptographic parameter selections MUST be recorded in versioned
  decision documents with context, alternatives, rationale, and consequences.

## Testing Requirements

- **Framework.** Automated tests MUST use Pytest. Test configuration and dependencies MUST
  be versioned in the repository.
- **Test-first for cryptography.** Approved test vectors MUST exist before the corresponding
  cryptographic implementation is accepted. Vectors MUST be derived independently, stored
  in the repository, and MUST NOT contain real credentials or production secrets.
- **Coverage.** The cryptographic core, policy engine, vault, and recovery logic MUST have
  comprehensive unit tests. Project-wide line coverage MUST be at least 90 percent, and
  cryptographic derivation and policy-enforcement modules MUST reach 100 percent branch
  coverage or document every justified exclusion. Coverage MUST NOT be improved with
  meaningless assertions.
- **Determinism tests.** Tests MUST prove that identical inputs and algorithm versions
  produce identical outputs across runs and supported Python versions, and that changed
  secrets, profiles, identifiers, or versions change the derived output as specified.
- **Policy tests.** Tests MUST verify minimum and maximum character counts, allowed and
  excluded character sets, incompatible policy rejection, length boundaries, and absence of
  modulo bias. Statistical tests MAY supplement, but MUST NOT replace, structural
  correctness arguments.
- **Negative tests.** Tests MUST cover wrong passphrase, wrong keyfile, corrupted keyfile,
  truncated keyfile, unsupported keyfile version, malformed vault, failed authentication
  tag, rollback or replacement scenarios, malformed profiles, and invalid imports.
- **Integration tests.** Tests MUST cover keyfile generation and verification, vault
  round-trips, backup and recovery, profile lifecycle, migration between supported versions,
  and the connections between core services and the GUI.
- **Security testing.** CI MUST run static security analysis, dependency vulnerability
  scanning, and secret scanning. Security-sensitive failures MUST block release.
- **Test isolation.** Tests MUST NOT use the network, real user data, real vaults, real
  keyfiles, or the user's home directory. Temporary directories and generated fixtures MUST
  be used and cleaned up.
- **CI gates.** The full test suite, linting, type checking, and security checks MUST pass
  on the supported platform before a task is validated or a release is approved.
- **Independent review.** Automated tests and convergence reports MUST NOT be presented as
  a substitute for independent security auditing.

## Documentation Standards

- **Required repository documents.** The repository MUST maintain `README.md`, `LICENSE`,
  `SECURITY.md`, `CONTRIBUTING.md`, `AGENTS.md`, `PROJECT_SPEC.md`,
  `PROJECT_PROGRESS.md`, `AI_WORKFLOW.md`, and a changelog. User, build, and security
  documentation MUST be sufficient for an independent person to inspect, build, install,
  test, and operate the application.
- **Architecture and cryptography.** `docs/` MUST contain an architecture document, a
  formal cryptographic design, a threat model, a recovery and migration guide, and a
  documented test-vector specification. The cryptographic design MUST precisely define
  input encoding, canonicalization, KDF parameters, key separation, domain-separation
  labels, deterministic generation, policy enforcement, versioning, error behavior, and
  test vectors, such that an independent implementation can reproduce results.
- **Accuracy.** Documentation MUST describe actual behavior. Security claims MUST be scoped,
  evidence-based, and explicit about limitations. Documentation MUST NOT promise protection
  that the design cannot provide.
- **Synchronization.** Changes to behavior, formats, algorithms, security properties, or
  workflows MUST update the affected documentation in the same task. Stale documentation is
  a defect.
- **No sensitive examples.** Examples, screenshots, fixtures, and test data MUST use
  fictitious services, accounts, passphrases, keyfiles, and vaults. Real secrets MUST NEVER
  appear in documentation or version control.
- **Decision records.** Architectural and cryptographic decisions MUST be recorded with
  date, status, context, alternatives considered, decision, and consequences.
- **Progress tracking.** `PROJECT_PROGRESS.md` MUST be updated after every successfully
  validated task with the completed task, current phase and step, branch, validation result,
  and last confirmed commit hash. A task MUST NOT be marked complete without validation, and
  a commit MUST NOT be recorded without its confirmed hash.
- **Style.** Documentation MUST be written in clear, concise Markdown with descriptive
  headings, working relative links, and consistent terminology. Long rationale SHOULD be
  wrapped for readability.

## Development Workflow and Quality Gates

- **Five phases.** Development MUST follow the approved five phases: (1) Project
  Foundation, (2) Specifications and Security Architecture, (3) Cryptographic Core,
  (4) Desktop Application, and (5) Testing and Distribution. Each phase MUST be divided into
  numbered, independently executable steps.
- **Nine Spec Kit stages.** Each significant feature or coherent group of features MUST use
  the complete Spec Kit workflow: Constitution, Specify, Clarify, Plan, Checklist, Tasks,
  Analyze, Implement, and Converge. Stages already completed for a feature MUST NOT be
  needlessly repeated, but no feature may enter implementation before its specification,
  clarification, plan, checklist, and tasks are reviewed and approved.
- **One task at a time.** The agent MUST plan the whole project, execute one step, validate
  it, report the result, and wait for explicit approval before continuing. It MUST NOT
  assume a command succeeded merely because it was issued.
- **Quality gates.** A task is complete only when: the approved scope is implemented, the
  relevant tests pass, linting and type checking pass, security checks pass, documentation is
  updated, and the project owner has reviewed the changes.
- **Git safety.** Before any approved commit, the agent MUST verify staged changes, confirm
  that no secrets, keyfiles, vaults, generated passwords, or sensitive test data are
  included, and verify that `.gitignore` protections are working. Accidental secret
  exposure MUST be treated as a security incident; deleting the file later does not remove
  it from history.
- **Commit and push authorization.** The agent MUST NOT commit without the explicit
  approval phrase `APPROVED. CREATE GIT COMMIT.` and MUST NOT push without the explicit
  approval phrase `APPROVED. PUSH TO GITHUB.` Commits MUST contain only changes belonging
  to the approved task. The commit hash MUST be reported after creation.
- **Branching.** `main` MUST contain only stable, validated, approved milestones. Substantial
  work MUST use feature branches such as `feature/project-foundation`,
  `feature/cryptographic-core`, `feature/password-generator`, `feature/encrypted-vault`, and
  `feature/desktop-interface`. Merges into `main` require validation and explicit approval.
- **Destructive operations.** History rewriting, forced pushes, hard resets, branch
  deletion, repository deletion, and overwriting existing project files require explicit
  authorization and a stated explanation of consequences. Existing work MUST be preserved
  whenever possible.
- **Error handling.** On failure, the agent MUST stop, analyze the root cause, explain the
  problem briefly, apply the minimum necessary correction, and wait for validation before
  resuming. It MUST NOT introduce unrelated tasks while resolving an error.
- **Scope discipline.** The agent MUST modify only files relevant to the approved task,
  MUST NOT implement future-phase functionality, and MUST NOT confuse planned work with
  completed work.

## Governance

- **Supremacy.** This constitution supersedes conflicting practices, templates, prompts, and
  convenience preferences. All specifications, plans, tasks, code reviews, and releases MUST
  verify compliance with it.
- **Compliance review.** Every plan and task review MUST include an explicit constitution
  check. Any complexity, dependency, or deviation MUST be justified in writing. Violations
  MUST block progress until resolved or until the constitution is formally amended.
- **Amendments.** Amendments require a documented proposal, rationale, impact analysis, and
  explicit project-owner approval. The amendment MUST update this file, its version, and any
  affected specifications, plans, and documentation. The Sync Impact Report MUST be
  completed for each amendment and removed before the amendment is committed.
- **Versioning.** Constitution versions follow semantic versioning: MAJOR for backward
  incompatible governance changes or principle redefinitions, MINOR for new principles or
  materially expanded guidance, and PATCH for clarifications and non-semantic refinements.
- **Ratification and review.** This constitution is ratified on 2026-12-01. It MUST be
  reviewed at the start of each phase and whenever a security-relevant architectural
  decision is proposed.
- **Runtime guidance.** `AGENTS.md`, `AI_WORKFLOW.md`, `PROJECT_SPEC.md`, and the Spec Kit
  artifacts provide operational guidance, but they MUST remain subordinate to this
  constitution.
- **Security review authority.** No release or public recommendation for real-world
  credentials may occur before the independent security review required by this
  constitution has been completed and its findings resolved or explicitly accepted by the
  project owner.

**Version**: 1.0.0 | **Ratified**: 2026-12-01 | **Last Amended**: 2026-12-01
