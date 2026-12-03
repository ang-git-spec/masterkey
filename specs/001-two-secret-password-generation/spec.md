# Feature Specification: Two-Secret Password Generation

**Feature Branch**: `001-two-secret-password-generation` (planned; branch not yet created)

**Created**: 2026-12-02

**Status**: Approved — 2026-12-03, project owner. Consistency clarifications applied
2026-12-03: a single "compatible installation" definition, an explicit no-repair rule in
FR-033, non-overlapping SC-001/SC-010 wording, and a concurrency and shared-use assumption.

**Input**: User description: "Initial core feature: two-secret authentication using a master passphrase and a >=256-bit binary keyfile, plus deterministic password generation and basic password policies."

## Clarifications

### Session 2026-12-02

- Q: How should the system confirm that the master passphrase and keyfile belong together in this feature? → A: Use a standalone local verification record created during setup; verification must not depend on the encrypted vault.
- Q: Which capabilities belong in the initial "policy basics" feature? → A: Basic scope: length, four character categories, excluded characters, and minimum counts per enabled category; custom allowed sets and per-category maximums are deferred.
- Q: How should service and account identifiers be normalized? → A: Both are trimmed, Unicode-normalized, and treated case-insensitively.
- Q: What minimum requirement should the master passphrase have? → A: 12–1024 Unicode code points and at most 4096 UTF-8 bytes, no forced character-class rules, and a non-blocking warning for obviously weak choices.
- Q: Where should the standalone verification record live? → A: Embedded in the keyfile so the keyfile plus passphrase remain sufficient on another compatible installation.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Establish two-secret access and generate a password (Priority: P1)

A user creates or selects a valid keyfile, enters a master passphrase, chooses a service and
account, applies a password policy, and receives a generated password. Both secrets are
required, and the same inputs always produce the same password.

**Why this priority**: This is the core value of MasterKey. Without two-secret access and
deterministic generation, no later feature can deliver a usable product.

**Independent Test**: Create a keyfile, enter a passphrase, define a simple service profile,
and generate a password. Repeat with identical inputs and confirm the same result. Repeat
with one secret missing or changed and confirm no password is produced.

**Acceptance Scenarios**:

1. **Given** a new user with no keyfile, **When** the user starts two-secret setup, **Then**
   the system creates a keyfile containing at least 256 bits of independent randomness and
   requires the user to provide a master passphrase.
2. **Given** a valid keyfile, master passphrase, service identifier, account identifier, and
   valid password policy, **When** the user requests a password, **Then** the system
   produces a password and does not persist it.
3. **Given** the same valid inputs and algorithm version, **When** the user generates the
   password repeatedly, after an application restart, or on another compatible installation,
   **Then** the system produces exactly the same password.
4. **Given** a missing master passphrase, a missing keyfile, or only one of the two secrets,
   **When** the user requests a password, **Then** the system refuses to generate and
   reports that authentication is incomplete.
5. **Given** a changed master passphrase, a changed keyfile, a changed service or account
   identifier, or a changed derivation-relevant policy, **When** the user requests a
   password, **Then** the system produces a different password or refuses the request as
   specified, and never silently returns the previous password.
6. **Given** the same service and account identifiers entered with different letter case or
   surrounding whitespace, **When** the user generates a password, **Then** the system
   produces the same password.
7. **Given** a master passphrase shorter than 12 code points, **When** the user attempts
   setup, **Then** the system rejects it with actionable guidance; **Given** a passphrase that
   meets the 12–1024 code-point and 4096-byte bounds but appears obviously weak, **When** the
   user continues, **Then** the system warns the user but permits setup.

---

### User Story 2 - Configure a basic password policy and receive a compliant password (Priority: P2)

A user configures password length, character categories, excluded characters, and minimum
required character counts, and receives a password that satisfies every configured rule.

**Why this priority**: Generated passwords must be usable with real services. Policy
compliance is required for the core feature to be trustworthy.

**Independent Test**: Run a documented matrix of valid and invalid policies. Confirm every
generated password satisfies its policy, and confirm impossible policies are rejected
before any password is produced.

**Acceptance Scenarios**:

1. **Given** a valid policy with a supported length, at least one enabled character
   category, and compatible minimum counts, **When** the user generates a password, **Then**
   the password has the requested length, uses only allowed characters, satisfies every
   minimum count, and contains no excluded characters.
2. **Given** a policy whose minimum counts exceed the requested length, **When** the user
   attempts to save or use it, **Then** the system rejects the policy with an actionable
   message and produces no password.
3. **Given** a policy with no enabled character category, an unsupported length, or an
   excluded character that conflicts with a required character, **When** the user attempts
   to generate, **Then** the system rejects the policy and produces no password.
4. **Given** a valid policy, **When** the user generates many passwords for different
   services, **Then** character selection remains deterministic for identical inputs and
   does not introduce a detectable bias toward any allowed character or category.

---

### User Story 3 - Detect invalid or incompatible secrets (Priority: P3)

A user supplies a passphrase and keyfile that do not belong together, or supplies a damaged,
replaced, or unsupported keyfile, and the system refuses to generate a password without
revealing which secret was wrong.

**Why this priority**: Explicit verification prevents silent use of the wrong secrets and
prevents a corrupted keyfile from producing an unexpected password.

**Independent Test**: Exercise wrong passphrase, wrong keyfile, corrupted keyfile, truncated
keyfile, unsupported keyfile version, and arbitrary non-keyfile input. Confirm every case is
rejected, no password is produced, and the message remains generic.

**Acceptance Scenarios**:

1. **Given** a valid keyfile and an incorrect master passphrase, **When** the user requests
   a password, **Then** the system rejects the request, produces no password, and does not
   state that the passphrase specifically was wrong.
2. **Given** a valid master passphrase and a keyfile from a different setup, **When** the
   user requests a password, **Then** the system rejects the request, produces no password,
   and does not state that the keyfile specifically was wrong.
3. **Given** a keyfile that is empty, truncated, corrupted, or has an unsupported format or
   version, **When** the user selects it, **Then** the system rejects it before generation
   with a clear, non-secret-revealing error.
4. **Given** an arbitrary file that is not a valid keyfile, **When** the user selects it,
   **Then** the system rejects it and does not treat its contents as key material.
5. **Given** a valid keyfile that has been renamed or moved, **When** the user selects it,
   **Then** authentication succeeds because the filename, extension, and location do not
   affect the result.

---

### User Story 4 - Reproduce a password later with a compatible version (Priority: P3)

A user returns later, or moves to another compatible installation, and regenerates the same
password using the same passphrase, keyfile, service profile, and algorithm version.

**Why this priority**: Determinism across time and installations is the central promise of
the product. An incompatible version must fail clearly rather than silently produce a
different password.

**Independent Test**: Record a generated password, restart the application, and regenerate
with the same inputs. Repeat on a second compatible installation. Attempt an unsupported
algorithm version and confirm a clear refusal.

**Acceptance Scenarios**:

1. **Given** the same passphrase, keyfile, service profile, and supported algorithm version,
   **When** the user regenerates after an application restart, **Then** the password is
   identical.
2. **Given** the same inputs on a second compatible installation, **When** the user copies
   the keyfile and enters the passphrase, **Then** the password is identical without
   requiring a separate verification artifact.
3. **Given** a profile or keyfile that requires an unsupported algorithm or format version,
   **When** the user attempts generation, **Then** the system refuses and explains that a
   compatible version is required.
4. **Given** a profile change that affects derivation, **When** the user attempts to save
   the change, **Then** the system warns that the password will change and requires explicit
   confirmation.

### Edge Cases

- The master passphrase is empty, whitespace-only below the minimum, whitespace-only at or
  above the minimum (accepted with a weak warning), or extremely long.
- The master passphrase contains Unicode characters that can be represented in more than
  one normalized form.
- The keyfile is missing, unreadable, empty, truncated, corrupted, or has an unsupported
  format or version.
- The keyfile is copied to another compatible installation without a separate verification
  artifact, and verification still succeeds.
- The keyfile is renamed, moved, or has a different extension.
- An arbitrary file is supplied in place of a keyfile.
- The keyfile and passphrase are each individually valid but do not belong together.
- The password policy length is shorter than the sum of required minimum counts.
- The password policy enables no character category.
- Every allowed character is excluded, or a required category has no available characters.
- The requested length is below or above the supported range.
- Service or account identifiers differ only by case, whitespace, or Unicode normalization.
- The same service and account are used with different policies.
- The algorithm or keyfile format version is unsupported.
- The user changes a profile after a password has already been generated.
- The user attempts to generate a password without explicitly confirming a policy change.
- Generated passwords or secrets would otherwise appear in logs, diagnostics, or persisted
  state.

## Requirements *(mandatory)*

### Functional Requirements

#### Two-Secret Authentication

- **FR-001**: The system MUST require both a master passphrase and a keyfile for password
  generation. Neither secret alone may be sufficient. The master passphrase MUST be 12–1024
  Unicode code points and at most 4096 UTF-8 bytes, measured on the user's input before NFC
  normalization, with no trimming. No uppercase, symbol, or other character-class
  composition rules are imposed. Obviously weak or common passphrases that meet the bounds
  MUST trigger a non-blocking warning.
- **FR-002**: The system MUST allow the user to create a new keyfile containing at least 256
  bits of independent randomness from a cryptographically secure source.
- **FR-003**: The keyfile MUST use a dedicated binary format with an identifiable format
  marker, a version indicator, and the embedded verification record needed for standalone
  verification.
- **FR-004**: The system MUST validate keyfile format, structure, length, version, and
  integrity before using its contents.
- **FR-005**: The system MUST reject empty, truncated, corrupted, arbitrary, and unsupported
  keyfiles without treating them as key material.
- **FR-006**: The keyfile filename, extension, and filesystem location MUST NOT affect
  authentication or generated output.
- **FR-007**: The system MUST allow the user to select an existing valid keyfile and MUST
  preserve its bytes exactly during use.
- **FR-008**: The system MUST NOT persist the master passphrase, raw keyfile contents, or
  generated passwords.
- **FR-009**: The master passphrase MUST NOT appear in logs, configuration, diagnostic
  reports, command output, or user-visible error details.

#### Verification and Failure Handling

- **FR-010**: The system MUST create a standalone verification record embedded in the
  keyfile during two-secret setup and use it to verify that the supplied master passphrase
  and keyfile are a valid pair before generating a password. Verification MUST NOT depend on
  the encrypted profile vault.
- **FR-011**: Verification MUST detect an incorrect passphrase, an incorrect keyfile, a
  corrupted keyfile, and an unsupported keyfile format or version.
- **FR-012**: Authentication failures MUST NOT reveal whether the passphrase, the keyfile,
  or the combination was incorrect.
- **FR-013**: Authentication failures MUST produce no password and MUST fail closed.
- **FR-014**: The system MUST allow a user to verify the two secrets without generating or
  displaying a password, using the embedded verification record.

#### Deterministic Generation

- **FR-015**: Password generation MUST use the master passphrase, keyfile, canonical service
  identifier, account identifier, password policy, and algorithm version.
- **FR-016**: For identical inputs and the same algorithm version, the system MUST produce
  exactly the same password.
- **FR-017**: Changing any derivation-relevant input MUST change the generated password,
  except for cryptographically negligible collision probability.
- **FR-018**: The system MUST apply deterministic, documented normalization to service and
  account identifiers: trim leading and trailing whitespace, apply Unicode normalization,
  and compare case-insensitively. Identifiers that differ only by case or insignificant
  whitespace MUST produce the same password.
- **FR-019**: The system MUST associate every generated result with the algorithm version
  used to produce it.
- **FR-020**: The system MUST refuse to generate when the required algorithm version is
  unsupported, rather than silently substituting another version.
- **FR-021**: A profile change that can affect derivation MUST trigger a warning and require
  explicit user confirmation before it is applied.
- **FR-022**: A derivation-relevant profile change MUST create or reference a new profile
  version.
- **FR-023**: The system MUST NOT display a generated password until the user explicitly
  requests it.
- **FR-024**: Generated passwords MUST remain transient and MUST NOT be written to
  persistent storage by the system.

#### Password Policy Basics

- **FR-025**: The system MUST support a configurable password length within a documented
  supported range.
- **FR-026**: The system MUST support enabling and disabling uppercase letters, lowercase
  letters, numbers, and symbols.
- **FR-027**: The system MUST support excluded characters and MUST guarantee that excluded
  characters never appear in a generated password.
- **FR-028**: The system MUST support a minimum required count for each enabled character
  category.
- **FR-029**: The system MUST reject a policy when no character category is enabled, when
  minimum counts cannot fit within the requested length, when an enabled category has no
  available characters, or when the length is outside the supported range.
- **FR-030**: Every generated password MUST satisfy the selected policy, including length,
  allowed characters, excluded characters, and minimum counts.
- **FR-031**: Character selection MUST be deterministic for identical inputs and MUST avoid
  modulo bias or any other systematic bias toward allowed characters.
- **FR-032**: The system MUST use a documented default symbol set and MUST allow the user to
  exclude individual symbols.
- **FR-033**: The system MUST reject any policy that violates FR-029 before producing any
  password, and MUST NOT clamp, default, or silently repair it.

#### Scope and Operation

- **FR-034**: Password generation and verification MUST operate locally without network
  access, cloud services, subscriptions, or external authentication.
- **FR-035**: The system MUST NOT transmit secrets, keyfile contents, profiles, or generated
  passwords over a network.
- **FR-036**: The system MUST provide actionable, non-secret-revealing messages for invalid
  policies, invalid keyfiles, unsupported versions, and authentication failures.
- **FR-037**: The system MUST document the supported keyfile format version, algorithm
  version, password length range, symbol set, identifier normalization rules, and the exact
  Python and Unicode versions used for canonicalization. The system MUST refuse to operate
  when the runtime Unicode version differs from the approved Unicode 15.0.0 tables.
- **FR-038**: The system MUST make the deterministic result reproducible by an independent
  implementation given the same documented inputs and algorithm version.

### Key Entities *(include if feature involves data)*

- **Master Passphrase**: The user-remembered secret. It is never persisted and is used only
  during verification and generation.
- **Keyfile**: A versioned binary container holding at least 256 bits of independent random
  material plus format, integrity metadata, and the embedded verification record. It is
  required in addition to the passphrase and is portable across compatible installations.
- **Service Profile**: The derivation context for one service and account, including the
  canonical service identifier, account identifier, password policy, profile version, and
  algorithm version.
- **Password Policy**: The rules a generated password must satisfy, including length,
  enabled character categories, excluded characters, and minimum counts per enabled
  category.
- **Generation Request**: The transient combination of the two secrets and a service profile
  submitted for verification and generation.
- **Generated Password**: The transient result returned to the user. It is not stored by the
  system.
- **Verification Result**: The success or generic failure outcome of checking that the
  passphrase and keyfile are a valid pair.
- **Verification Record**: A standalone authentication artifact embedded in the keyfile
  during setup that allows the system to verify the passphrase-keyfile pair without the
  encrypted vault or a separate file. It must not contain either secret in recoverable form.
- **Algorithm Version**: The version identifier that defines the deterministic generation
  behavior and is required to reproduce a password.
- **Keyfile Format Version**: The version identifier that defines the keyfile structure and
  validation rules.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Across 100 repeated generations with identical inputs in a single process, 100%
  of generated passwords are identical.
- **SC-002**: Across the documented policy test matrix, 100% of generated passwords satisfy
  every configured policy rule, with zero violations.
- **SC-003**: Across the documented invalid-input matrix, 100% of wrong passphrase, wrong
  keyfile, corrupted keyfile, truncated keyfile, arbitrary file, and unsupported version
  cases produce no password.
- **SC-004**: 100% of authentication failures return a generic message that does not identify
  which secret was incorrect, and 0 secret values appear in messages or logs.
- **SC-005**: 100% of generated keyfiles contain at least 256 bits of independent random
  material as verified by the documented format and length requirements.
- **SC-006**: After a complete setup, verification, and generation session, 0 occurrences of
  the master passphrase, raw keyfile contents, or generated password appear in persisted
  files, logs, or diagnostic output.
- **SC-007**: During setup, verification, and generation, the system makes 0 outbound network
  connections.
- **SC-008**: 100% of impossible or incompatible policies are rejected before any password
  is produced.
- **SC-009**: A scripted first-run validation on the reference platform completes keyfile
  creation, verification, and the first password generation in under 2 minutes. End-user
  usability testing is deferred to the desktop-interface feature.
- **SC-010**: 100% of valid profiles regenerate the same password after an application
  restart or migration to a compatible installation.
- **SC-011**: Across 1,000,000 generated characters per set, a chi-square goodness-of-fit
  test at a family-wise α = 0.001 with Bonferroni correction for the five sets (uppercase,
  lowercase, digits, symbols, and the enabled union; per-set α′ = 0.0002) shows no bias.
  Critical values are precomputed by the independent reference generator and committed in
  `tests/vectors/v1/statistics.json`.
- **SC-012**: An independent implementation using the documented inputs, normalization
  rules, and algorithm version reproduces the same test passwords.
- **SC-013**: In 100% of verification tests, the standalone verification record embedded in
  the keyfile correctly accepts a matching passphrase-keyfile pair and rejects a mismatched
  pair without requiring the encrypted vault.
- **SC-014**: 100% of master passphrases shorter than 12 code points are rejected, 100% of
  passphrases exceeding 1024 code points or 4096 UTF-8 bytes are rejected, and 100% of
  passphrases that meet the bounds but match the documented weak-passphrase heuristic
  trigger a non-blocking warning.
- **SC-015**: 100% of keyfiles copied to a second compatible installation verify and
  regenerate correctly using only the passphrase and keyfile, with no separate verification
  artifact.

## Assumptions

- The product is used by a single local user per operating-system account.
- The core is synchronous and does not coordinate concurrent processes. Concurrent keyfile
  creation targeting the same path is not supported; callers MUST serialize writes. Repeated
  sequential keyfile creation and generation by the same local user are supported. Sharing
  one keyfile across operating-system accounts, and concurrent multi-account use, are out of
  scope for version 1.0. Copying a keyfile to another compatible installation is supported
  as described by SC-015.
- The user is responsible for storing and backing up the keyfile separately from the
  encrypted profile data. Losing the keyfile or passphrase is treated as permanent loss of
  access unless an approved recovery mechanism exists.
- The initial supported password length range is 8 through 128 characters, with a default of
  16. Exact bounds may be refined during planning without weakening policy validation.
- The master passphrase must contain 12–1024 Unicode code points and at most 4096 UTF-8
  bytes on the input before NFC normalization. No character-class composition rules are
  imposed. Passphrases below 12 code points are rejected; obviously weak passphrases that
  meet the bounds trigger a non-blocking warning.
- Basic policy scope for this feature includes length, the four standard character
  categories, excluded characters, and minimum counts per enabled category. Custom allowed
  character sets, per-category maximum counts, profile CRUD, profile history, and profile
  import/export are deferred to a later profile-management feature.
- The initial keyfile format version and algorithm version are version 1. They must be
  explicitly identified and must be refused when unsupported.
- A *compatible installation* is a MasterKey installation on a supported platform running
  CPython 3.12.x with the approved Unicode 15.0.0 tables, using algorithm version 1 and
  keyfile format version 1. Only compatible installations are expected to reproduce the same
  password. Any other runtime, Unicode version, algorithm version, or keyfile format version
  is refused rather than approximated. SC-001, SC-010, and SC-015 use this definition.
- Identifier normalization rules are documented in the technical plan. Service and account
  identifiers are trimmed, Unicode-normalized, and treated case-insensitively.
- Explicit verification of the two secrets is in scope and uses a standalone verification
  record embedded in the keyfile during setup. The keyfile plus passphrase are sufficient on
  another compatible installation; no separate verification artifact is required.
  Verification must work without the encrypted vault and must not rely on unverified keyfile
  contents. The record's format and protection are defined in the technical plan.
- The initial feature defines core behavior. Full desktop navigation, clipboard management,
  session locking, encrypted vault storage, backup and recovery, biometrics, hardware
  security keys, and cloud synchronization are out of scope.
- No network access is required or permitted for this feature.
- The system must not claim protection against a compromised operating system, malware,
  keyloggers, or clipboard monitors.
