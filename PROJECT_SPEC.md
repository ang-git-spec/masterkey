# PROJECT_SPEC.md — MasterKey Project Specification

**Status**: Phase 3 — Cryptographic Core. Feature 001 (two-secret password generation) and
Feature 002 (encrypted vault, persistent profiles, encrypted backup, restore, recovery, and
migration boundaries) are implemented under `src/masterkey/` and offline-validated (296
passed, 0 failed, 88 environment-dependent skips; 13 generated vault/backup vectors plus
per-directory manifests; `compileall` clean). The authoritative pytest/coverage/Ruff/mypy/`pip-audit`/`detect-secrets`
run, hash-checked lock files, and independent cryptographic and source-code review remain
pending in the approved CPython 3.12 / Unicode 15.0.0 environment. No desktop interface
exists yet.
**Version**: 0.2.0
**Last updated**: 2026-12-03

This document describes MasterKey's objectives, scope, architecture, and preliminary
technical direction. It is not authorization to implement. The governing document is
`.specify/memory/constitution.md`; detailed feature requirements belong in approved Spec
Kit artifacts.

## 1. Purpose

MasterKey is a professional, open-source, local-first Linux desktop application that
generates deterministic passwords from two independent cryptographic secrets:

1. A master passphrase remembered by the user.
2. An independently generated random keyfile containing at least 256 bits of cryptographic
   randomness.

Both secrets are mandatory. MasterKey combines them with service-specific password
profiles so that the same inputs and algorithm version always regenerate exactly the same
password.

The user only needs to remember the master passphrase and securely preserve the keyfile.
MasterKey never claims protection against a compromised operating system or endpoint.

## 2. Vision

Provide a transparent, auditable, offline alternative to password managers that store
generated passwords. Users should be able to inspect the source, build the application,
run the tests, reproduce cryptographic results, and verify that no hidden network
communication or secret storage exists.

## 3. Goals and Non-Goals

### Goals

- Generate strong, policy-compliant passwords deterministically.
- Require two independent secrets so neither alone is sufficient.
- Keep all sensitive operations local and offline.
- Store service profiles and policies in an authenticated, encrypted local vault.
- Provide encrypted backup, export, import, and recovery workflows.
- Offer a native-feeling Ubuntu desktop experience with PySide6.
- Maintain independently reproducible test vectors and cryptographic documentation.
- Remain open source under GPL-3.0.
- Support independent security review before real-world credential use is recommended.

### Non-Goals

- Protecting secrets from malware, keyloggers, or an attacker controlling the operating
  system.
- Cloud synchronization, subscriptions, or third-party password storage.
- Biometrics or hardware security keys in version 1.0.
- Multi-device synchronization or complex profile sharing.
- Storing generated passwords, the master passphrase, or raw keyfiles.
- Replacing operating-system authentication or full-disk encryption.

## 4. Users and Use Cases

Primary users are privacy-conscious Linux users who want deterministic, recoverable
passwords without storing each password.

Representative use cases:

- Generate a password for a personal email account from a 12-character policy.
- Generate a longer password with symbols for a bank account.
- Maintain multiple accounts for the same service.
- Change a website's password policy and receive a warning that the generated password may
  change.
- Export an encrypted vault and keyfile for migration to another computer.
- Verify that a supplied keyfile and passphrase are correct before trusting a vault.

## 5. Two-Secret Architecture

### 5.1 Master Passphrase

- Created by the user during initial setup.
- Remembered by the user and never permanently stored.
- Supports long, memorable passphrases.
- Fed into a memory-hard key-derivation function.
- Never appears in logs, diagnostics, configuration files, or reports.

### 5.2 Independent Random Keyfile

- Generated with a cryptographically secure random source.
- Contains at least 256 bits of independent randomness.
- Uses a dedicated binary format with a format identifier and version.
- Validated for structure, length, and version before use.
- Supports export and import.
- Independent of the master passphrase.
- Its filename, extension, and filesystem location do not affect authentication.
- Arbitrary files are not accepted as keyfiles in version 1.0.
- An explicit verification mechanism embedded in the keyfile detects an incorrect or
  corrupted keyfile and an incorrect passphrase.

### 5.3 Derivation Inputs

Deterministic password generation uses:

- Master passphrase
- Independent random keyfile
- Canonical service identifier
- Account identifier
- Password profile
- Algorithm version

The same inputs and algorithm version must produce exactly the same password. Changing
any derivation-relevant input must produce a different result.

### 5.4 Verification

Two-secret verification uses a standalone verification record embedded in the keyfile, as
required by Feature 001 FR-010. Verification does not depend on the encrypted vault and
works on another compatible installation with only the passphrase and keyfile.

Verification must detect:

- Incorrect master passphrase
- Incorrect keyfile
- Corrupted or truncated keyfile
- Unsupported keyfile format or version
- Invalid or tampered verification record

A modified keyfile must not be assumed to produce an error automatically. Verification
must be explicit. Authentication failures must not reveal whether the passphrase, the
keyfile, or the combination was incorrect; structural failures may be reported
specifically. The verification record construction is defined in
`docs/cryptographic-architecture.md`.

## 6. Functional Scope for Version 1.0

### 6.1 Keyfile Management

- Generate a new keyfile with at least 256 bits of randomness.
- Validate keyfile format, version, length, and integrity before use.
- Export and import keyfiles without altering their bytes.
- Verify keyfile backups.
- Reject arbitrary files and unsupported versions safely.

### 6.2 Deterministic Password Generation

- Produce identical output for identical inputs and algorithm version.
- Use cryptographically strong pseudorandom derivation.
- Support arbitrary valid password policies.
- Guarantee configured minimum and maximum character counts.
- Avoid modulo bias through rejection sampling or another formally justified method.
- Reject incompatible policies safely.
- Include algorithm versioning and independent test vectors.
- Apply canonicalization consistently to service and account identifiers.

### 6.3 Password Policy Management

Support:

- Configurable password length
- Uppercase, lowercase, number, and symbol categories
- Custom allowed character sets
- Excluded characters
- Minimum and maximum counts per character category
- Validation of incompatible requirements
- Predefined password templates

Every generated password must satisfy its selected policy. Character selection must be
deterministic, unbiased, and documented.

### 6.4 Service Profile Management

Users must be able to:

- Create, edit, delete, and duplicate profiles
- Search services
- Manage multiple accounts per service
- Configure custom password policies
- Import and export profiles
- Maintain profile history
- Use predefined templates

Each profile should include service name, canonical domain, account identifier, password
length, character requirements, allowed characters, excluded characters, profile version,
and algorithm version. Any change affecting derivation must produce a warning and a new
profile version.

### 6.5 Encrypted Local Vault

The vault contains service profiles, account identifiers, password policies, profile
versions, algorithm versions, and application preferences. The initial recommendation is
a versioned, encrypted JSON envelope.

The vault must:

- Use authenticated encryption with AES-256-GCM.
- Use a unique nonce for every encryption operation under the same key.
- Verify the authentication tag before consuming plaintext.
- Never contain the master passphrase, raw keyfile, or generated passwords.
- Use atomic file replacement for writes.
- Support backup integrity verification.
- Document that authenticated encryption does not prevent deletion, rollback, or
  replacement of an older valid vault.

SQLite is not part of version 1.0 unless future requirements justify it through an approved
architecture decision.

Implementation status (2026-12-03): Feature 002 implements this vault as
`vault-format-v1` / `vault-content-v1` under `src/masterkey/vault/`. Vault writes atomically
replace the prior artifact, retain `vault.mkvault.bak`, use a best-effort rollback marker,
and fail closed on wrong secrets, tampering, unsupported versions, and oversized input. The
rollback marker is unauthenticated and is not rollback protection; see
`docs/threat-model.md` Section 13.2 and `specs/002-encrypted-vault-backup/release-review.md`.

### 6.6 Backup and Recovery

Implement:

- Encrypted vault export and import
- Keyfile export
- Keyfile backup verification
- Recovery testing
- Migration to another computer

Recovery requires the master passphrase, the original keyfile, an encrypted vault backup,
and a compatible algorithm version. Losing either secret is treated as permanent loss of
access unless a valid, approved recovery mechanism exists. MasterKey must never claim that
recovery is possible without the required cryptographic material.

Implementation status (2026-12-03): Feature 002 implements encrypted backup creation,
verification, restore, recovery from an interrupted write, version refusal, and a v1
migration boundary under `src/masterkey/backup/` and `src/masterkey/vault/`. Restore replaces
content and never merges; it preserves `vault.mkvault.pre-restore`, keeps the live `vault_id`,
and sets `generation = max(current, source) + 1`. Recovery is limited to the passphrase, the
original keyfile, an encrypted backup, and a compatible version. Loss of either secret is
permanent loss of access. These are the only approved recovery paths; no other recovery claim
is supported.

### 6.7 Desktop Interface

Technology: Python + PySide6.

The application must behave like regular Ubuntu desktop software and must not require a
terminal for normal use. Main sections:

- **Dashboard**: generate passwords
- **Services**: manage websites and accounts
- **Profiles**: configure password policies
- **Security**: manage master passphrase and keyfile
- **Backups**: export and restore data
- **Settings**: application preferences

Password generation interface requirements:

- Master passphrase input
- Keyfile selection
- Service and account selection
- Password policy display
- Generate password button
- Password visibility toggle
- Copy-to-clipboard button
- Generated passwords are not displayed automatically
- Configurable clipboard clearing, recommended default 30 seconds
- Configurable idle session locking

### 6.8 Additional Security Features

Version 1.0 may include, subject to approved design:

- Automatic session locking
- Automatic clipboard clearing
- Restrictive filesystem permissions
- Memory-exposure minimization
- Keyfile integrity verification
- Encrypted backups

Biometrics and hardware security keys are postponed until after version 1.0 and must not
silently replace the two-secret model.

### 6.9 Packaging and Distribution

- Initial target: Ubuntu 24.04 LTS.
- Initial package: Ubuntu/Debian `.deb`.
- Future formats: AppImage and Flatpak.
- GitHub Actions should automate testing, security checks, packaging, and release
  generation.
- Reproducible builds, signed releases, and software provenance are future goals.

## 7. Security Scope

### 7.1 Baseline Cryptographic Proposal

The table records the proposed technologies and their current approval status. Argon2id and
the HKDF-SHA-256 construction are approved by decisions D-01 and D-02. Deterministic
generation and vault encryption are approved by the generation and vault specifications
(2026-12-03). Remaining items are pending Phase 2 evaluation and approval.

| Component | Proposed technology | Status |
|---|---|---|
| Passphrase-based derivation | Argon2id | Approved 2026-12-02 (D-01) |
| Key separation | HKDF-SHA-256 | Approved 2026-12-02 (D-02) |
| Deterministic generation | HMAC-SHA-256 | Approved 2026-12-03 — D-05, D-06; algorithm in `docs/password-generation-spec.md` |
| Vault encryption | AES-256-GCM | Approved 2026-12-03 (V-01, V-03) |
| Random generation | Python `secrets` | Implemented for Feature 001 keyfile generation |
| Language | Python | Implemented for Feature 001 core |
| GUI | PySide6 | Proposed |
| Storage | Encrypted JSON | Proposed |
| Testing | Pytest | Proposed |
| Packaging | Debian `.deb` | Proposed |

Established libraries must be used. Cryptographic primitives must never be implemented
from scratch.

### 7.2 Required Security Properties

- Both secrets mandatory; neither alone sufficient.
- Explicit keyfile and passphrase verification.
- Independent keys for password generation and vault encryption.
- Domain separation for every derived key and pseudorandom output.
- Versioned KDF parameters and cryptographic formats.
- Deterministic regeneration across supported versions.
- Unbiased character selection.
- Policy guarantees for minimum and maximum character counts.
- Authenticated encryption with unique nonces.
- Atomic vault writes.
- No permanent storage of secrets.
- No secrets in logs, diagnostics, or source control.
- No network communication.

### 7.3 Threat Model and Limitations

A formal threat model is mandatory before cryptographic implementation. It must evaluate:

- Theft of the encrypted vault
- Theft of the keyfile alone
- Theft of the passphrase alone
- Offline brute-force attacks
- Accidental keyfile modification
- Malicious software
- Keyloggers
- Clipboard monitoring
- Compromised operating systems
- Backup theft
- Dependency compromise
- Malicious application updates

The threat model must state what MasterKey protects against and what it cannot. MasterKey
must not claim protection from malware or attackers controlling the operating system.
Python cannot guarantee complete secure erasure of sensitive memory; swap, core dumps, and
crash reports must be documented as limitations.

### 7.4 Independent Security Review

Before MasterKey is recommended for real-world credentials, the project requires:

- Independent cryptographic architecture review
- Independent source-code security review
- Automated security testing
- Dependency vulnerability checks
- Recovery testing
- Security documentation
- Review of the complete password-generation algorithm

Passing automated tests alone does not establish cryptographic security.

## 8. Conceptual Data Formats

Exact byte layouts, encodings, and schemas are documented in
`docs/cryptographic-architecture.md` where resolved; remaining schemas must be defined and
approved before the affected implementation.

- **Keyfile**: binary, with format identifier, version, KDF parameters, random key
  material, integrity protection, and the embedded verification record. The 144-byte v1
  layout is defined in the cryptographic architecture and remains versioned.
- **Vault**: versioned encrypted envelope containing ciphertext, nonce, authentication tag,
  format version, and KDF parameters. The JSON schema and associated data are defined by
  V-01, V-03, and V-04 in `docs/vault-and-backup-spec.md`.
- **Profile**: versioned structure containing service, account, policy, and algorithm
  metadata. The in-vault schema is defined by V-04; import/export schema is pending.
- **Backup**: encrypted vault export with integrity verification and version metadata,
  defined by V-02 and V-03 in `docs/vault-and-backup-spec.md`.

## 9. Version 1.0 Scope Summary

Included:

- Two-secret authentication
- Keyfile creation and verification
- Deterministic password generation
- Configurable password policies
- Encrypted local vault
- Service and account profiles
- Encrypted backup and recovery
- Basic graphical interface
- Automated testing
- Security documentation

Excluded from version 1.0:

- Biometrics
- Hardware security key integration
- Cloud synchronization
- Multiple-device synchronization
- Complex profile-sharing functionality
- Linux distribution packaging beyond the initial Ubuntu/Debian target
- SQLite storage unless separately justified
- Any network capability

## 10. Architectural Decisions and Status

Status reflects project-owner approvals recorded on 2026-12-02 and 2026-12-03. The Feature
001 specification is approved; its plan, research, data model, contracts, checklist, and
tasks were approved on 2026-12-03. The Feature 001 core is implemented and offline-validated.
The Feature 002 encrypted vault, persistent profiles, encrypted backup, restore, recovery,
and migration boundaries are implemented and offline-validated; the authoritative validation
suite and independent security review are pending. `README.md`, `LICENSE`, `SECURITY.md`,
`CONTRIBUTING.md`, and `CHANGELOG.md` exist; `SECURITY.md` records that independent security
review is pending. Approved decisions still require the reviewed technical plan and do not by
themselves authorize a commit, release, or real-world credential use.

| Decision | Preference | Status |
|---|---|---|
| License | GPL-3.0 | Approved — `LICENSE` added 2026-12-03 |
| Language | Python | Implemented for Feature 001 core |
| GUI | PySide6 | Proposed |
| KDF | Argon2id (v19; 64 MiB, t=3, p=4 defaults) | Approved 2026-12-02 (D-01) |
| Key separation | HKDF-SHA-256 with per-context salts and labels | Approved 2026-12-02 (D-02) |
| Deterministic generation | HMAC-SHA-256 stream; constructive minima plus shuffle | Approved 2026-12-03 — D-05, D-06; algorithm in `docs/password-generation-spec.md` |
| Vault encryption | AES-256-GCM | Implemented for Feature 002 (V-01, V-03) |
| Random source | Python `secrets` | Implemented for Features 001 and 002 |
| Keyfile format | `MKEYFILE` v1, 144-byte layout | Approved 2026-12-02 (D-08) |
| Keyfile randomness | At least 256 bits | Required |
| Keyfile verification | Embedded verification record | Approved 2026-12-02 (Feature 001 FR-010) |
| Vault format | Versioned encrypted JSON envelope | Implemented for Feature 002 (V-01, V-03, V-04) |
| Profile history | Preserve bounded historical snapshots inside the vault | Implemented for Feature 002 (V-04) |
| Backup format | `backup-format-v1` with independent `K_backup` | Implemented for Feature 002 (V-03) |
| Restore semantics | Replace content; `generation = max(current, source) + 1` | Implemented for Feature 002 (V-06) |
| Rollback marker | Best-effort, unauthenticated advisory marker | Implemented for Feature 002; not rollback protection |
| Clipboard clearing | Clear only if contents still match | Proposed |
| Session locking | Configurable idle timeout | Proposed |
| Initial Ubuntu target | Ubuntu 24.04 LTS | Proposed |
| Packaging | Debian `.deb` first | Proposed |
| Biometrics | Postpone until after v1.0 | Decided by scope |
| Hardware security keys | Postpone until after v1.0 | Decided by scope |
| Git workflow | OpenCode operates; owner approves commits and pushes | Required |

## 11. Open Items Requiring Phase 2 Clarification

The following must be resolved and documented before the affected implementation begins:

Status note: items 2, 4, 5, 7, and 15 are resolved by approved decisions D-01, D-02, D-04,
D-08, and D-10. Items 6, 8, 9, 10, and 18 are resolved by the approved generation and
vault specifications and decisions V-01 to V-04 and V-08. Item 11's verification model is
resolved by Section 5.4; its error taxonomy remains open. Item 12 is resolved by
project-owner approval of the threat model. Other items remain open.

1. Final cryptographic primitive selection and library choices. **Partially resolved by
   D-01 and D-02; library versions remain open.**
2. Argon2id parameters: memory, iterations, parallelism, salt size, calibration method, and
   parameter versioning. **Resolved by D-01.**
3. Exact combination of passphrase-derived and keyfile-derived material, including ordering
   and encoding.
4. HKDF salt, info labels, output lengths, and domain-separation registry. **Resolved by
   D-02.**
5. Canonicalization rules for service names, domains, and account identifiers, including
   Unicode handling. **Resolved by D-04.**
6. Exact deterministic password-generation algorithm, including rejection-sampling bounds
   and policy-satisfaction strategy. **Resolved by D-05, D-06, and the approved
   `docs/password-generation-spec.md`.**
7. Exact keyfile binary layout, field sizes, integrity mechanism, and version encoding.
   **Resolved by D-08.**
8. Exact vault JSON envelope schema, associated data, nonce management, and KDF metadata.
   **Resolved by V-01 and V-03 in `docs/vault-and-backup-spec.md`.**
9. Profile schema, import/export format, and profile-history storage model. **In-vault
   schema and history resolved by V-04; import/export format remains open.**
10. Backup format, integrity metadata, and migration/version-compatibility policy.
    **Resolved by V-02, V-03, V-08, and the migration rules in
    `docs/vault-and-backup-spec.md`.**
11. Verification flow is resolved by Section 5.4 and the embedded verification record.
    The error taxonomy is resolved for Feature 001 by the plan's typed errors, generic
    authentication message, and task T049 (FR-012, FR-036).
12. Threat-model acceptance criteria and documented residual risks. **Resolved by
    project-owner approval of the threat model 2026-12-03.**
13. Memory-handling strategy and honest documentation of Python limitations. **Resolved
    for Feature 001 by the data model and architecture Section 16.1: best-effort buffer
    overwrites with documented non-guarantees.**
14. Clipboard and session-lock behavior, including failure modes.
15. Independent test-vector source, review process, and committed vector format.
    **Resolved by D-10.**
16. Dependency versions, lock-file strategy, and vulnerability-scanning tooling.
    **Resolved for Feature 001 by the plan: constrained dependencies, hash-checked lock
    files, and `pip-audit`/`detect-secrets` CI gates (T002–T005, T060).**
17. Debian packaging dependencies, desktop integration, and release-signing approach.
18. Whether profile history is stored inside the vault or in a separate encrypted artifact.
    **Resolved by V-04: bounded history is stored inside the vault.**
19. Error-message policy that avoids secret leakage while remaining actionable.
20. Independent security review scope, timing, and acceptance criteria. **Project-owner
    review completed 2026-12-03; external independent review remains recommended before
    release.**

## 12. Success Criteria

Version 1.0 is successful when:

- All approved feature specifications, plans, checklists, and tasks are complete.
- Deterministic test vectors pass across supported versions.
- Policy guarantees and unbiased selection are demonstrated.
- Keyfile verification reliably detects wrong, corrupted, and unsupported keyfiles.
- Vault encryption, authentication, atomic writes, backup, and recovery are tested.
- No secrets are stored or logged.
- The desktop application performs the approved workflows without a terminal.
- Automated tests, linting, type checks, and security scans pass in CI.
- Documentation is complete and accurate.
- An independent security review has been completed and findings resolved or explicitly
  accepted.
- Packaging installs and runs on the target Ubuntu release.

## 13. Change Control

Changes to scope, architecture, cryptographic design, or version-1.0 boundaries require an
approved specification update or architecture decision record. Changes affecting password
derivation require explicit algorithm or profile version changes and compatibility tests.
This document must remain consistent with the constitution and approved Spec Kit artifacts.
