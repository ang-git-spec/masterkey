# Feature Specification: PySide6 Desktop Application

**Feature Branch**: `003-desktop-application`  
**Created**: 2026-12-04  
**Status**: Draft — specification remediated after `/speckit.analyze` (A1-A13); implementation not approved.

**Input**: User description: "Phase 4 PySide6 desktop application feature (main navigation sections, session idle-lock mechanism, authentication and password-generation view with passphrase input, keyfile picker, service/account selectors, policy view, visibility toggle, timed clipboard clear, service/account management, policy & profile-history workflows, security settings, and encrypted backup/export/import/recovery workflows, strictly preserving local-first offline operation with no cloud, network, or telemetry)."

## Clarifications

### Session 2026-12-04

- Q: What are the authoritative clipboard/lock/reveal timeout ranges? → A: Use the approved vault-schema ranges from `docs/vault-and-backup-spec.md` (V-04): `clipboard_clear_seconds` 0-3600 (default 30, 0 disables), `lock_timeout_seconds` 0-86400 (default 300, 0 disables), `reveal_timeout_seconds` 0-3600 (default 15, 0 requires manual hide). "0 disables" means the feature is off; non-zero values must be within the stated range.
- Q: Does reveal timeout apply in Feature 003? → A: Yes. The passphrase visibility toggle is manual (FR-003); `reveal_timeout_seconds` is a stored preference (Feature 002 schema) and the desktop settings view must expose it. A value of 0 means no automatic re-mask; a non-zero value re-masks after the configured seconds.

### Environment blockers (open — not implementation gaps)

- **T064 (Feature 002)**: Open. Code remediation for the FR-026 lock-scope gap is complete (commit `3cd9605`); authoritative validation remains blocked by runtime mismatch (CPython 3.14.4 / Unicode 16.0.0 vs approved CPython 3.12.x / Unicode 15.0.0) and absent `argon2-cffi`, `pytest`, `coverage`, `ruff`, `mypy`, `pip-audit`, `detect-secrets`.
- **Feature 001 T003/T043/T055/T056**: Open/partial for the same environment mismatch and absent `argon2-cffi`/dev tools. No code remediation claimed.
- **Independent cryptographic and source-code security review**: Pending before any real-world credential use (per constitution and Feature 002 release review).

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Launch and navigate the main application shell (Priority: P1)

A user opens the desktop application and sees the main navigation sections (vault, backup, profiles, security, help).

**Why this priority**: Provides the entry point; all other functionality is reachable from this shell.

**Independent Test**: Application launches; navigation sections are visible and keyboard-focusable; selecting a section changes the central view; returning home shows the vault view.

**Acceptance Scenarios**:

1. **Given** the application is not running, **When** the user launches it, **Then** the main window appears with navigation sections for vault, backup, profiles, security, and help.
2. **Given** the application is running, **When** the user selects a navigation section, **Then** the corresponding view is shown without restarting the application.
3. **Given** an unlocked session, **When** the configured idle-lock timeout elapses with no activity, **Then** the session locks and requires both secrets to unlock again.

---

### User Story 2 - Authenticate with passphrase and keyfile (Priority: P1)

A user enters a master passphrase and selects a keyfile to unlock an existing vault or create a new one.

**Why this priority**: The two-secret model is the core security boundary.

**Independent Test**: Correct passphrase + valid keyfile unlocks; wrong passphrase or invalid keyfile is rejected with a non-secret message; passphrase visibility toggle works.

**Acceptance Scenarios**:

1. **Given** no unlocked session, **When** the user provides the correct passphrase and a valid keyfile for an existing vault, **Then** the vault is unlocked and the main shell is available.
2. **Given** no unlocked session, **When** the user provides an incorrect passphrase or an invalid/corrupt keyfile, **Then** authentication fails with a message containing no secret material and the session remains locked.
3. **Given** the authentication view, **When** the user toggles passphrase visibility, **Then** the passphrase display switches between masked and visible; if reveal timeout is non-zero, it re-masks after the configured timeout.

---

### User Story 3 - Manage services and accounts (Priority: P2)

A user adds, edits, and removes services/accounts and assigns a policy per service.

**Why this priority**: Organizes password generation contexts and policy enforcement.

**Independent Test**: User can create a service/account with a policy, edit it, generate from it, and remove it with explicit confirmation.

**Acceptance Scenarios**:

1. **Given** an unlocked vault, **When** the user adds a service and account with a valid policy, **Then** the profile is stored and shown in the profile list.
2. **Given** an existing profile, **When** the user edits a derivation-relevant policy field, **Then** the next generation uses the updated policy and profile version/history rules are applied.
3. **Given** an existing profile, **When** the user confirms removal, **Then** the profile and its history are removed from the active vault content; the removal is persisted only after explicit confirmation.

---

### User Story 4 - Configure policy and review profile history (Priority: P2)

A user views/modifies password policy settings and can review profile history.

**Why this priority**: Policy drives deterministic generation; history supports audit/recovery decisions.

**Independent Test**: A derivation-relevant policy change increments profile version and appends history; a preference-only change does not.

**Acceptance Scenarios**:

1. **Given** a selected profile, **When** the user changes length/categories/minimums/exclusions, **Then** the policy is validated and saved.
2. **Given** a derivation-relevant profile change, **When** it is saved, **Then** `profile_version` increments by exactly 1 and a history snapshot is appended.
3. **Given** a preference-only change, **When** it is saved, **Then** no profile version increment and no history snapshot occurs.

---

### User Story 5 - Use timed clipboard clear (Priority: P2)

A user copies a generated password and the clipboard is cleared according to configured settings.

**Why this priority**: Reduces accidental secret exposure.

**Independent Test**: With timeout > 0, copied password is cleared after configured seconds; with timeout 0, no automatic clear occurs.

**Acceptance Scenarios**:

1. **Given** clipboard clear is enabled (`clipboard_clear_seconds` in 1-3600), **When** a password is copied, **Then** the clipboard is cleared after the configured timeout unless the clipboard content no longer matches the copied value.
2. **Given** clipboard clear is disabled (`clipboard_clear_seconds` = 0), **When** a password is copied, **Then** no automatic clipboard clear occurs.

---

### User Story 6 - Configure security settings (Priority: P3)

A user configures idle-lock and reveal-timeout preferences and reviews security limitations.

**Why this priority**: Centralizes local security posture settings.

**Independent Test**: Changed timeout values persist and affect subsequent lock/reveal behavior.

**Acceptance Scenarios**:

1. **Given** the security settings view, **When** the user sets `lock_timeout_seconds` to a valid value, **Then** the value is persisted and used for future idle-lock behavior.
2. **Given** the security settings view, **When** the user sets `reveal_timeout_seconds` to a valid value, **Then** the value is persisted and used for passphrase reveal behavior.
3. **Given** the security/help view, **When** the user reads the threat-model summary, **Then** it states approved mitigations and explicit non-claims (including no protection against compromised OS/malware and no recovery without required secrets).

---

### User Story 7 - Backup, export, import, and recovery workflows (Priority: P3)

A user creates/verifies/restores encrypted backups and exports/imports keyfiles using the two-secret model.

**Why this priority**: Enables local recovery and migration without cloud services.

**Independent Test**: Backup create/verify/restore works with explicit confirmation; keyfile export/import preserves exact bytes and verifies integrity.

**Acceptance Scenarios**:

1. **Given** an unlocked valid vault, **When** the user creates a backup, **Then** the backup is written atomically, validated, and the vault backup counter/generation rules are applied.
2. **Given** a backup file, **When** the user verifies it without applying, **Then** the backup is validated and the live vault/marker are unchanged.
3. **Given** a selected backup, **When** the user confirms restore, **Then** the current vault is preserved as a pre-restore copy, vault content is replaced by validated backup content, and generation advances as specified.
4. **Given** a keyfile export request, **When** export completes, **Then** the exact keyfile bytes are written with restrictive permissions and integrity is verified before success.
5. **Given** a keyfile import/create-vault request, **When** the keyfile is invalid, **Then** import is rejected with a non-secret error and no vault is created/modified.

### Edge Cases

- Wrong passphrase, wrong keyfile, missing keyfile, or corrupted keyfile: reject with non-secret message; no vault content revealed.
- Vault file missing but prior backup copy exists: offer recovery path; never silently start empty.
- Concurrent vault access / lock contention: show "vault is in use" style non-secret error; no partial write.
- Clipboard unavailable or clipboard content changed before timeout: no crash; clear only when content still matches the copied value.
- Invalid timeout input (negative, non-integer, out of range): reject and keep previous valid setting.
- Backup verify/restore on tampered or wrong-version file: fail closed with non-secret error; live vault unchanged.
- Restore confirmation declined: no changes to live vault or marker.
- Service removal confirmation declined: no changes.
- Disk full / unwritable XDG directory / permission error: fail closed; preserve previous valid vault/backup.
- Backward system clock on write: refuse write that would violate monotonic timestamp rules.
- Session lock during sensitive display: clear passphrase field, generated-password display, and any decrypted secret-bearing UI state.
- Application exit while unlocked: clear sensitive UI state; never persist generated passwords or decrypted content.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001 (Two-secret gate)**: The system MUST require a verified master passphrase and a verified keyfile before creating, unlocking, or mutating a vault.
- **FR-002 (Main shell)**: The system MUST provide a main navigation shell with sections for vault, backup, profiles, security, and help.
- **FR-003 (Authentication view)**: The system MUST provide an authentication view that collects passphrase and keyfile, supports passphrase visibility toggle, and keeps the session locked on failure.
- **FR-004 (Timed clipboard clear)**: The system MUST allow users to enable/disable automatic clipboard clearing using `clipboard_clear_seconds` (integer, 0-3600; 0 disables; default 30). When enabled, copied secret values are cleared after the configured timeout only if the clipboard still contains the copied value.
- **FR-005 (Policy configuration)**: The system MUST allow per-profile policy configuration for length (8-128, default 16), uppercase/lowercase/digits/symbols enablement, per-category minimums, and excluded characters, and MUST reject invalid/incompatible policies.
- **FR-006 (Service/account/profile management)**: The system MUST allow users to add, edit, and remove service/account profiles. Derivation-relevant changes MUST increment `profile_version` by exactly 1 and append a bounded history snapshot; preference-only changes MUST NOT increment version or append history. Profile removal requires explicit confirmation and removes the profile and its history from active vault content.
- **FR-007 (Security settings)**: The system MUST expose `lock_timeout_seconds` (integer 0-86400; 0 disables; default 300) and `reveal_timeout_seconds` (integer 0-3600; 0 requires manual hide; default 15), persist valid values, and apply them to idle-lock and reveal behavior.
- **FR-008 (Backup/export/import/recovery)**: The system MUST support local encrypted backup create/verify-without-apply/restore and keyfile export/import workflows using the two-secret model. Restore/overwrite actions require explicit confirmation; verify-without-apply MUST NOT modify live vault or marker; keyfile export MUST preserve exact bytes and verify integrity before success.
- **FR-009 (Local-first/offline only)**: The system MUST operate locally and offline. It MUST NOT require or perform cloud storage, network communication, telemetry, analytics, or external authentication.
- **FR-010 (No plaintext secret persistence)**: The system MUST NOT persist generated passwords, decrypted vault content, raw keyfile bytes, or passphrase material to disk, logs, or diagnostics. On lock or exit, the UI MUST clear sensitive fields/state (passphrase input, revealed secret, generated password display, decrypted profile details) as far as the platform allows.
- **FR-011 (Safe failures)**: The system MUST fail closed on authentication, format, version, integrity, permission, storage, and lock-contention errors; user-facing errors MUST be actionable and MUST NOT contain secrets.

### Key Entities *(include if feature involves data)*

- **User**: Session owner bound by passphrase + keyfile.
- **Vault**: Encrypted local store (`vault-content-v1`) containing profiles/preferences/counters.
- **StoredProfile**: Service/account derivation context with policy, version, timestamps, bounded history.
- **Policy**: Password derivation rules (length, categories, minimums, exclusions, symbol set).
- **HistorySnapshot**: Prior derivation-relevant profile state (bounded, oldest dropped when full).
- **Preferences**: Non-derivation settings (`clipboard_clear_seconds`, `lock_timeout_seconds`, `reveal_timeout_seconds`).
- **Backup**: Encrypted vault snapshot (`backup-format-v1`) for verify/restore.
- **Keyfile**: Versioned 144-byte MKEYFILE v1 secret required with passphrase.
- **GeneratedPassword**: Transient generated value, never persisted.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Users can launch the application and reach any primary section (vault/backup/profiles/security/help) in <= 2 seconds on the target Linux desktop baseline.
- **SC-002**: Correct passphrase + valid keyfile unlocks the target vault; incorrect passphrase or invalid keyfile fails with no secret material disclosed.
- **SC-003**: For a selected profile, generated passwords have exactly `Policy.length` characters and satisfy configured category minimums and exclusion rules.
- **SC-004**: Derivation-relevant profile edits increment `profile_version` by exactly 1 and append one history snapshot; preference-only edits produce no version increment and no history snapshot.
- **SC-005**: When `clipboard_clear_seconds` is 1-3600, copied secrets are cleared after the configured timeout only if clipboard content still matches; when 0, no automatic clear occurs.
- **SC-006**: `lock_timeout_seconds` and `reveal_timeout_seconds` values within approved ranges are persisted and applied; invalid values are rejected without changing stored settings.
- **SC-006b**: Backup creation/restore follows atomic-write and generation/backup-counter rules; verify-without-apply leaves live vault and marker unchanged.
- **SC-007**: Restore requires explicit confirmation, preserves a pre-restore copy, and replaces vault content only after successful validation.
- **SC-008**: Keyfile export writes exact 144 bytes with restrictive permissions and verifies integrity; invalid keyfile import fails closed.
- **SC-009**: The feature operates with no cloud/network/telemetry behavior in design and acceptance tests; all data paths are local user-controlled directories.
- **SC-010**: Generated passwords and decrypted secret material are not written to persistent storage/logs and are cleared from UI/session state on lock or exit.

## Assumptions

- Linux desktop target (X11/Wayland), local user account, XDG base directories available/fallbacks usable.
- Feature 001 and Feature 002 cores are the authoritative cryptographic/storage behavior; this feature orchestrates them and does not redefine cryptography.
- Approved vault-schema ranges/defaults are authoritative (clipboard 0-3600 default 30; lock 0-86400 default 300; reveal 0-3600 default 15).
- Authoritative runtime/validation target remains CPython 3.12.x / Unicode 15.0.0 with required dev tools; current environment blockers (T064, Feature 001 T003/T043/T055/T056) remain open.
- Independent cryptographic and source-code security review remains pending before real-world credential use.
