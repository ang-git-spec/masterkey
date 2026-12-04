# Tasks: PySide6 Desktop Application

**Input**: Design documents from `specs/003-desktop-application/`  
**Prerequisites**: `plan.md`, `spec.md`, `data-model.md`, `research.md`, `quickstart.md`, `contracts/README.md`

**Tests**: Not requested in the feature specification. No test-task generation required; independent test criteria are captured in user stories.

**Organization**: Tasks are grouped by user story. Every task cites at least one FR, one SC (SC-001..SC-010, including SC-006b), and exact `data-model.md Entity.field` citations.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependency on incomplete work)
- **[Story]**: `[US1]`..`[US7]`
- All tasks include FR/SC/Entity.field citations in the description.

## Phase 1: Setup (Shared)

**Purpose**: Create GUI package skeleton and wiring points (no cryptography reimplementation).

- [x] T001 Create desktop GUI package skeleton `src/masterkey/gui/__init__.py`, `src/masterkey/gui/app.py`, `src/masterkey/gui/main_window.py` with local-only entry wiring. [FR-002, FR-009] [SC-001, SC-009] [Entity: Vault.vault_id, Vault.content_version]
- [x] T002 [P] Add GUI state/controller module `src/masterkey/gui/state.py` for session/vault view state (no persistence of secrets). [FR-001, FR-010] [SC-002, SC-010] [Entity: Vault.generation, Vault.backup_counter, GeneratedPassword.value]
- [x] T003 [P] Add GUI presentation helpers module `src/masterkey/gui/formatting.py` for non-secret error/status mapping and timestamp/display formatting. [FR-011, FR-010] [SC-002, SC-010] [Entity: Vault.created_at, Vault.updated_at, StoredProfile.created_at, StoredProfile.updated_at]

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Shared components required by all stories.

**⚠️ CRITICAL**: Complete before user-story phases.

- [x] T004 Implement authentication/session service adapter in `src/masterkey/gui/services/auth_service.py` using existing core keyfile/vault APIs (two-secret gate, no secret logging). [FR-001, FR-011] [SC-002, SC-008] [Entity: Keyfile.magic, Keyfile.format_version, Keyfile.kdf_id, Keyfile.kdf_version, Keyfile.file_size, Keyfile.salt, Keyfile.key_material, Keyfile.integrity_tag]
- [x] T005 Implement vault/session adapter in `src/masterkey/gui/services/vault_service.py` for create/unlock/lock/mutate flows, preserving generation/backup-counter/profile/preference invariants. [FR-001, FR-008, FR-010, FR-011] [SC-002, SC-006b, SC-007, SC-010] [Entity: Vault.vault_id, Vault.content_version, Vault.generation, Vault.backup_counter, Vault.profiles, Vault.preferences]
- [x] T006 [P] Implement profile/policy adapter in `src/masterkey/gui/services/profile_service.py` for add/edit/remove, canonicalization-at-generation boundary, version/history rules. [FR-005, FR-006, FR-011] [SC-003, SC-004] [Entity: StoredProfile.profile_id, StoredProfile.service, StoredProfile.account, StoredProfile.policy, StoredProfile.algorithm_version, StoredProfile.profile_version, StoredProfile.history]
- [x] T007 [P] Implement backup/keyfile adapter in `src/masterkey/gui/services/backup_service.py` for create/verify/restore/export/import orchestration. [FR-008, FR-011] [SC-006b, SC-007, SC-008] [Entity: Backup.backup_id, Backup.created_unix, Backup.source_vault_id, Backup.source_generation, Backup.ciphertext, Keyfile.file_size, Keyfile.integrity_tag]
- [x] T008 Implement sensitive-state clearing utility in `src/masterkey/gui/security.py` (clear passphrase inputs, revealed secrets, generated password, decrypted profile details on lock/exit). [FR-010, FR-011] [SC-010, SC-002] [Entity: GeneratedPassword.value, Keyfile.key_material, StoredProfile.service, StoredProfile.account]
- [x] T009 Implement local settings persistence adapter in `src/masterkey/gui/services/settings_service.py` for non-secret UI preferences mirroring vault preference constraints (no cloud/network). [FR-004, FR-007, FR-009] [SC-005, SC-006, SC-009] [Entity: Preferences.clipboard_clear_seconds, Preferences.lock_timeout_seconds, Preferences.reveal_timeout_seconds]

**Checkpoint**: Foundation ready; user stories can proceed.

---

## Phase 3: User Story 1 - Launch and navigate main application shell (Priority: P1) 🎯 MVP

**Goal**: Launchable local desktop shell with navigation.
**Independent Test**: App launches; sections switch; locked state blocks protected views.

- [ ] T010 [US1] Implement main window/navigation shell in `src/masterkey/gui/main_window.py` with vault/backup/profiles/security/help sections. [FR-002, FR-009] [SC-001, SC-009] [Entity: Vault.vault_id, Vault.content_version]
- [ ] T011 [US1] Implement startup/locked-home routing in `src/masterkey/gui/app.py` and `src/masterkey/gui/state.py` (default locked view, no secret preload). [FR-001, FR-010] [SC-001, SC-002, SC-010] [Entity: Vault.generation, GeneratedPassword.value]
- [ ] T012 [P] [US1] Add navigation/view wiring in `src/masterkey/gui/views/__init__.py` and `src/masterkey/gui/views/placeholders.py` for section switching without app restart. [FR-002] [SC-001] [Entity: Vault.profiles, Vault.preferences]

**Checkpoint**: US1 independently navigable.

---

## Phase 4: User Story 2 - Authenticate with passphrase and keyfile (Priority: P1)

**Goal**: Two-secret unlock/create flow.
**Independent Test**: Correct secrets unlock; incorrect secrets fail closed; visibility toggle works.

- [ ] T013 [US2] Implement authentication view in `src/masterkey/gui/views/auth_view.py` (passphrase input, keyfile picker, visibility toggle, non-secret errors). [FR-001, FR-003, FR-011] [SC-002] [Entity: Keyfile.magic, Keyfile.file_size, Keyfile.integrity_tag]
- [ ] T014 [US2] Wire unlock/create actions in `src/masterkey/gui/controllers/auth_controller.py` to auth/vault services (no secret persistence). [FR-001, FR-003, FR-010] [SC-002, SC-010] [Entity: Vault.vault_id, Vault.generation, Keyfile.key_material]
- [ ] T015 [US2] Integrate lock-state transitions and sensitive-state clear on auth failure/lock in `src/masterkey/gui/main_window.py`. [FR-001, FR-010, FR-011] [SC-002, SC-010] [Entity: GeneratedPassword.value, Vault.updated_at]

**Checkpoint**: US2 independently functional.

---

## Phase 5: User Story 3 - Manage services and accounts (Priority: P2)

**Goal**: Profile CRUD with explicit confirmation on removal.
**Independent Test**: Add/edit/remove profile; remove requires confirmation.

- [ ] T016 [US3] Implement profiles list/detail view in `src/masterkey/gui/views/profiles_view.py` (service/account/policy summary). [FR-006] [SC-004] [Entity: StoredProfile.profile_id, StoredProfile.service, StoredProfile.account, StoredProfile.profile_version]
- [ ] T017 [US3] Implement profile create/edit controller in `src/masterkey/gui/controllers/profile_controller.py` with policy validation and explicit remove confirmation. [FR-005, FR-006, FR-011] [SC-003, SC-004] [Entity: StoredProfile.policy, StoredProfile.algorithm_version, StoredProfile.history, Policy.length, Policy.upper, Policy.lower, Policy.digits, Policy.symbols]
- [ ] T018 [P] [US3] Implement policy form widgets in `src/masterkey/gui/widgets/policy_form.py` (length/categories/minimums/exclusions). [FR-005, FR-011] [SC-003] [Entity: Policy.length, Policy.minimums, Policy.excluded, Policy.symbol_set_id]

**Checkpoint**: US3 independently functional.

---

## Phase 6: User Story 4 - Configure policy and review profile history (Priority: P2)

**Goal**: Policy edits obey version/history rules.
**Independent Test**: Derivation-relevant change increments version/appends snapshot; preference-only does not.

- [ ] T019 [US4] Implement profile history view in `src/masterkey/gui/views/history_view.py` showing bounded snapshots. [FR-006] [SC-004] [Entity: HistorySnapshot.profile_version, HistorySnapshot.service, HistorySnapshot.account, HistorySnapshot.policy, HistorySnapshot.algorithm_version, HistorySnapshot.updated_at]
- [ ] T020 [US4] Wire derivation-relevant vs preference-only save path in `src/masterkey/gui/controllers/profile_controller.py`. [FR-006, FR-007] [SC-004, SC-006] [Entity: StoredProfile.profile_version, StoredProfile.history, StoredProfile.updated_at, Preferences.lock_timeout_seconds]
- [ ] T021 [P] [US4] Implement generation preview/action panel in `src/masterkey/gui/views/generate_view.py` (explicit user action; transient display). [FR-005, FR-010] [SC-003, SC-010] [Entity: GeneratedPassword.value, Policy.length, Policy.excluded, StoredProfile.service, StoredProfile.account]

**Checkpoint**: US4 independently functional.

---

## Phase 7: User Story 5 - Use timed clipboard clear (Priority: P2)

**Goal**: Configurable clipboard clear with safe semantics.
**Independent Test**: 1-3600 clears after timeout when unchanged; 0 disables.

- [ ] T022 [US5] Implement clipboard settings/control in `src/masterkey/gui/views/security_view.py` for `clipboard_clear_seconds` (0-3600). [FR-004, FR-007] [SC-005, SC-006] [Entity: Preferences.clipboard_clear_seconds]
- [ ] T023 [US5] Implement clipboard service in `src/masterkey/gui/services/clipboard_service.py` (copy, timeout clear only if value unchanged, no-op when disabled). [FR-004, FR-010, FR-011] [SC-005, SC-010] [Entity: Preferences.clipboard_clear_seconds, GeneratedPassword.value]
- [ ] T024 [P] [US5] Wire copy action from generate view/controller to clipboard service in `src/masterkey/gui/controllers/generate_controller.py`. [FR-004, FR-010] [SC-005, SC-010] [Entity: GeneratedPassword.value, Preferences.clipboard_clear_seconds]

**Checkpoint**: US5 independently functional.

---

## Phase 8: User Story 6 - Configure security settings (Priority: P3)

**Goal**: Persist/apply lock/reveal settings; show honest security limits.
**Independent Test**: Valid settings persist/apply; invalid rejected; limitations shown.

- [ ] T025 [US6] Implement security settings view in `src/masterkey/gui/views/security_view.py` for lock/reveal timeouts and threat-model summary. [FR-007, FR-009, FR-011] [SC-006, SC-009] [Entity: Preferences.lock_timeout_seconds, Preferences.reveal_timeout_seconds]
- [ ] T026 [US6] Implement idle-lock/reveal-timeout controller in `src/masterkey/gui/controllers/security_controller.py` (apply timeouts, re-mask, lock on idle). [FR-003, FR-007, FR-010] [SC-006, SC-010] [Entity: Preferences.lock_timeout_seconds, Preferences.reveal_timeout_seconds, GeneratedPassword.value]
- [ ] T027 [P] [US6] Add non-secret threat-model/help content view in `src/masterkey/gui/views/help_view.py` including no-cloud/no-recovery-without-secrets limitations. [FR-009, FR-011] [SC-009] [Entity: Vault.content_version, Keyfile.format_version]

**Checkpoint**: US6 independently functional.

---

## Phase 9: User Story 7 - Backup, export, import, and recovery workflows (Priority: P3)

**Goal**: Local backup/restore/export/import with confirmations and safe failures.
**Independent Test**: Create/verify/restore backup; export/import keyfile; verify-without-apply makes no live changes.

- [ ] T028 [US7] Implement backup view in `src/masterkey/gui/views/backup_view.py` (create/verify/restore actions, confirmations, status). [FR-008, FR-011] [SC-006b, SC-007] [Entity: Backup.backup_id, Backup.created_unix, Backup.source_vault_id, Backup.source_generation]
- [ ] T029 [US7] Implement backup controller in `src/masterkey/gui/controllers/backup_controller.py` (create/verify-without-apply/restore with confirmation and pre-restore preservation). [FR-008, FR-010, FR-011] [SC-006b, SC-007, SC-010] [Entity: Backup.ciphertext, Vault.generation, Vault.backup_counter, Vault.updated_at]
- [ ] T030 [P] [US7] Implement keyfile export/import UI flow in `src/masterkey/gui/views/keyfile_view.py` and `src/masterkey/gui/controllers/keyfile_controller.py`. [FR-008, FR-001, FR-011] [SC-008, SC-002] [Entity: Keyfile.magic, Keyfile.format_version, Keyfile.file_size, Keyfile.salt, Keyfile.key_material, Keyfile.integrity_tag]

**Checkpoint**: US7 independently functional.

---

## Phase 10: Polish & Cross-Cutting Concerns

**Purpose**: Cross-story hardening and docs.

- [ ] T031 [P] Wire application exit/lock cleanup in `src/masterkey/gui/app.py` to clear sensitive UI/session state. [FR-010] [SC-010] [Entity: GeneratedPassword.value, Keyfile.key_material]
- [ ] T032 [P] Add/confirm GUI package exports and module boundaries in `src/masterkey/gui/__init__.py` (no crypto reimplementation, no network modules). [FR-009] [SC-009] [Entity: Vault.content_version, Policy.symbol_set_id]
- [ ] T033 Update feature quickstart/check notes in `specs/003-desktop-application/quickstart.md` only if needed to match remediated spec ranges/flows (no code). [FR-004, FR-007] [SC-005, SC-006] [Entity: Preferences.clipboard_clear_seconds, Preferences.lock_timeout_seconds, Preferences.reveal_timeout_seconds]
- [ ] T034 Record implementation-readiness note in `specs/003-desktop-application/plan.md` context only if required by spec-kit flow (no status inflation). [FR-011] [SC-009] [Entity: Vault.generation, Backup.source_generation]

**Checkpoint**: Ready for owner review / implementation approval gate.

## Dependencies & Execution Order

- **Phase 1 (Setup)**: no dependencies.
- **Phase 2 (Foundational)**: depends on Phase 1; blocks all user stories.
- **US1 (P1)**: depends on Phase 2; MVP.
- **US2 (P1)**: depends on Phase 2 and US1 shell/state.
- **US3 (P2)**: depends on US2 (unlocked vault session) and Phase 2.
- **US4 (P2)**: depends on US3 profile/policy UI.
- **US5 (P2)**: depends on US4 generate flow and Phase 2 settings/clipboard services.
- **US6 (P3)**: depends on US1 shell and Phase 2 settings/security utilities.
- **US7 (P3)**: depends on US2 authenticated session and Phase 2 backup/keyfile adapters.
- **Polish**: depends on selected stories.

### Dependency Graph (story level)

- Setup -> Foundational -> US1 -> US2 -> {US3, US6, US7}
- US3 -> US4 -> US5

### Parallel Opportunities

- T002, T003 can run in parallel after T001.
- T006, T007, T009 can run in parallel after T004/T005 contracts are stable.
- US6 and US7 can run in parallel after US2.
- Within stories, tasks marked [P] touch different files.

## Implementation Strategy

### MVP First (US1 + US2)
1. Complete Phase 1-2.
2. Complete US1, then US2.
3. **STOP and VALIDATE**: unlock/create/lock flow with no secret persistence.

### Incremental Delivery
1. Add US3/US4 (profiles/policy/history).
2. Add US5 (clipboard clear).
3. Add US6/US7 (security settings + backup/recovery).
4. Re-run `/speckit.analyze` and required validation before any implementation claim.

## Traceability Notes (A2/A8)

- FR coverage: FR-001..FR-011 mapped across T001-T034.
- SC coverage: SC-001, SC-002, SC-003, SC-004, SC-005, SC-006, SC-006b, SC-007, SC-008, SC-009, SC-010 mapped.
- Every task cites exact `data-model.md Entity.field` names.
- Constrained-field coverage: all `Vault.*`, `StoredProfile.*`, `Policy.*`, `HistorySnapshot.*`, `Preferences.*`, `Backup.*`, `Keyfile.*`, and `GeneratedPassword.value` fields are cited at least once.
- **N/A (explicit)**: No `User.*` fields exist in data model (session owner only); no task citation required.

## Environment Blockers (must remain documented)

- **T064 (Feature 002)**: open. FR-026 lock-scope code remediation complete (commit `3cd9605`); authoritative validation blocked by CPython 3.14.4 / Unicode 16.0.0 vs approved CPython 3.12.x / Unicode 15.0.0 and absent `argon2-cffi`, `pytest`, `coverage`, `ruff`, `mypy`, `pip-audit`, `detect-secrets`.
- **Feature 001 T003/T043/T055/T056**: open/partial for same environment mismatch and missing dev tools/argon2-cffi.
- **Independent cryptographic and source-code security review**: pending before real-world credential use.

## Execution Progress (2026-12-04)

- [x] T001-T034 scaffolding artifacts created in dependency order (Phase 1-10). Checkboxes marked for scaffold implementation; **runtime validation remains unverified**.
- Wiring remediation: main window now wires profiles/history/generate/backup/security/keyfile views and controllers (scaffold-level). Keyfile export path hardened (atomic temp+fsync+replace, 0600 best-effort, integrity verification before success).
- Validation: `python3 -m compileall -q src tests` passed (syntax compile only). No GUI runtime tests executed.
- Blocked/not runnable: PySide6 missing (cannot launch GUI, exercise widgets, clipboard/idle timers); argon2-cffi/pytest/coverage/ruff/mypy/pip-audit/detect-secrets missing; CPython 3.14.4/Unicode 16.0.0 vs approved CPython 3.12.x/Unicode 15.0.0.
- Open blockers unchanged: T064 and Feature 001 T003/T043/T055/T056; independent cryptographic/source-code security review pending.
- No secrets/keyfiles/vaults/backups/locks/markers/.env files created. No packages installed. No commits/pushes.
