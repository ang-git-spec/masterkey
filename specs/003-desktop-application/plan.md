# Implementation Plan: PySide6 Desktop Application

**Branch**: `003-desktop-application` | **Date**: 2026-12-04 | **Spec**: `specs/003-desktop-application/spec.md`
**Input**: Feature specification from `specs/003-desktop-application/spec.md`

## Summary

Build a local-first PySide6 desktop shell that orchestrates the existing Feature 001 (generation/keyfile/policy) and Feature 002 (vault/backup/storage) cores. The GUI adds navigation, authentication, profile/policy management, security settings, and backup/export/import/recovery workflows without reimplementing cryptography. No cloud, network, telemetry, or plaintext-secret persistence.

## Technical Context

**Language/Version**: Python 3 (approved target CPython 3.12.x / Unicode 15.0.0 for authoritative validation; current environment CPython 3.14.4 / Unicode 16.0.0 is a documented blocker).  
**Primary Dependencies**: `masterkey` core package (Features 001/002), PySide6 (GUI), Linux/XDG filesystem conventions.  
**Storage**: Local XDG data/state directories (`~/.local/share/masterkey`, `~/.local/state/masterkey` fallbacks as specified); vault/backup/marker/lock files per Feature 002 spec.  
**Testing**: `pytest`/coverage/ruff/mypy/pip-audit/detect-secrets in approved environment (blocked); offline compile/smoke checks only where environment allows.  
**Target Platform**: Linux desktop (X11/Wayland).  
**Project Type**: Desktop application (single Python package + GUI shell).  
**Performance Goals**: SC-001..SC-010 (launch/navigation responsiveness, correct auth/generation behavior, timeout behavior, safe backup/recovery, no secret persistence).  
**Constraints**: Constitution I-VIII; local-only; no secret persistence; two-secret model; atomic writes; approved preference ranges (clipboard 0-3600, lock 0-86400, reveal 0-3600).  
**Scale/Scope**: Single-user local vault; <=10,000 profiles; bounded history (50/profile); local backups.

## Environment Blockers (open)

- **T064 (Feature 002)**: open. FR-026 lock-scope code remediation is complete (commit `3cd9605`); authoritative validation blocked by CPython 3.14.4/Unicode 16.0.0 vs approved CPython 3.12.x/Unicode 15.0.0 and absent `argon2-cffi`, `pytest`, `coverage`, `ruff`, `mypy`, `pip-audit`, `detect-secrets`.
- **Feature 001 T003/T043/T055/T056**: open/partial for the same environment mismatch and missing dev tools/argon2-cffi.
- **Independent security review**: pending before real-world credential use.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

- **I. Security Before Convenience**: PASS. No plaintext secret persistence; lock/exit clears sensitive UI state; clipboard clear is configurable and best-effort.
- **II. Two-Secret Model**: PASS. Passphrase + keyfile required for vault create/unlock/mutate/backup/restore.
- **III. Deterministic/Versioned**: PASS. Reuses Feature 001/002 versioned algorithms/formats; profile version/history rules preserved.
- **IV. Local-First/No Hidden Comms**: PASS. No cloud/network/telemetry.
- **V. Spec Before Implementation**: PASS (gate). This plan/spec/tasks are pre-implementation artifacts.
- **VI. Verifiable Correctness**: PASS WITH BLOCKER. Tests/vectors exist in core; authoritative validation blocked by T064/T003/T043/T055/T056 environment.
- **VII. Simplicity/Minimal Deps**: PASS. Reuse existing cores; PySide6 only for GUI.
- **VIII. Approval-Gated/Incremental**: PASS. No code/commits/pushes without approval.

**Post-design re-check**: No constitution violation introduced by remediation. A10 adds explicit lock/exit clearing requirement/task to satisfy Principle I.

## Project Structure

### Documentation (this feature)

```text
specs/003-desktop-application/
├── plan.md
├── research.md
├── data-model.md
├── quickstart.md
├── checklists/
│   └── requirements.md
├── contracts/
│   └── README.md
└── tasks.md
```

### Source Code (repository root)

```text
src/masterkey/
├── generation/          # Feature 001
├── crypto/              # Features 001/002
├── keyfile/             # Features 001/002
├── vault/               # Feature 002
├── backup/              # Feature 002
├── policy/              # Feature 001/002
├── identity/            # Feature 001
└── __init__.py

tests/                   # existing Feature 001/002 tests/vectors
```

**Structure Decision**: Single-project layout. Desktop GUI implementation (future, approved phase only) will be a thin `src/masterkey/gui/` (or equivalent approved package) orchestrating existing cores; no cryptography reimplementation. No external API contracts are required beyond existing Python core APIs; `contracts/README.md` documents this explicitly.

## Complexity Tracking

| Violation | Why Needed | Simpler Alternative Rejected Because |
|-----------|------------|-------------------------------------|
| None | N/A | N/A |

## Implementation Readiness Note (2026-12-04)

- Step 3 code scaffolding for T001-T034 was created (no GUI runtime validation). This does not close validation gates.
- Open blockers remain: PySide6 missing; T064 and Feature 001 T003/T043/T055/T056; CPython 3.14.4/Unicode 16.0.0 vs approved CPython 3.12.x/Unicode 15.0.0; missing argon2-cffi and dev tools; independent security review pending.
