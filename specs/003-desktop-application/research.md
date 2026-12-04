# Research: Environment Blockers and Convergence Findings

**Generated**: 2026-12-04

## T064: Authoritative Validation Blockers

**Status**: Open — environment limitations prevent authoritative validation.

**Problem**: The approved runtime environment for full validation is CPython 3.12.x with Unicode 15.0.0 and `argon2-cffi`. The current runtime is CPython 3.14.4 with Unicode 16.0.0.

**Specific mismatches**:

| Aspect | Current | Required | Impact |
|--------|---------|----------|--------|
| Python version | 3.14.4 | 3.12.x | Language feature differences; library compatibility |
| Unicode version | 16.0.0 | 15.0.0 | `idnorm-v1` canonicalization may produce different results; `unicodedata` behavior differences |
| `argon2-cffi` | absent | required for Feature 001 KDF derivation | Feature 001 KDF cannot be tested without this dependency |
| `pytest` | absent | required for full validation suite | Offline `compileall` check only possible |
| `coverage` | absent | required for coverage metrics | — |
| `ruff` | absent | required for linting | — |
| `mypy` | absent | required for static type checking | — |
| `pip-audit` | absent | required for security dependency scanning | — |
| `detect-secrets` | absent | required for secret scanning | — |

**Consequences**:

- Feature 001: T003, T043, T055, T056 remain open/partial; 164 passed/0 failed/22 skipped on last run; authoritative validation pending.
- Feature 002: T064 remains open; 296 passed/0 failed/88 skipped on last run; vector cross-validation completed (13 vault + 5 backup vectors); `compileall` clean.
- Feature 003 (this feature): Dependent on Features 001/002 being available at runtime; no new validation requirements introduced; blockers documented as assumptions.

**Resolution claim**: Authoritative validation requires CPython 3.12.x + Unicode 15.0.0 + `argon2-cffi` + `pytest` + `coverage` + `ruff` + `mypy` + `pip-audit` + `detect-secrets`. Until this environment is available, all validation is offline/evidence-based only.

---

## Feature 001 Blockers (T003/T043/T055/T056)

**Status**: Open/partial — same environment mismatch as T064.

| Task | Description | Blocker |
|------|-------------|---------|
| T003 | Hash-checked lock files | CPython 3.14.4/Unicode 16.0.0 vs. 3.12/15.0.0 |
| T043 | Production timing | CPython 3.14.4/Unicode 16.0.0 vs. 3.12/15.0.0 |
| T055 | Final sync | CPython 3.14.4/Unicode 16.0.0 vs. 3.12/15.0.0 |
| T056 | Full validation | CPython 3.14.4/Unicode 16.0.0 vs. 3.12/15.0.0; absent `argon2-cffi` |

**Note**: These are identical environment blockers to T064; no code remediation can resolve Unicode version drift.

---

## Feature 002 Blockers (T064)

**Status**: Open — see T064 detailed analysis above.

**Code remediation**: FR-026 lock-scope gap remediated in commit `3cd9605`; exclusive advisory lock now held across full read-modify-write cycle in VaultSession mutation paths (`_write_exact()`, `replace_keyfile()`, `create()`). Contention returns `StorageError(code=CODE_VAULT_IN_USE, message="The vault is in use.")`.

**Code cannot resolve**: Unicode version drift, absent `argon2-cffi`, missing dev tools.

---

## Convergence Findings (Phase 3)

**FR-026 Lock-Scope Gap**: Remediated — code change complete (commit `3cd9605`). Classification: `partial`/`HIGH`. The exclusive advisory lock is now held for the full read-modify-write cycle across VaultSession mutation paths (`_write_exact()`, `replace_keyfile()`, `create()`). Contention returns clear "vault is in use" error. T064 remains open for environment reasons only.

**No other convergence findings** for Phase 3 core beyond FR-026.

---

## Assumptions (Carried Forward from spec.md)

- Approved runtime: CPython 3.12.x / Unicode 15.0.0 with `argon2-cffi` (T064 blocks authoritative validation until environment available).
- Feature 001 core already implemented and validated (164 passed/0 failed/22 skipped last run).
- Feature 002 core already implemented and validated (296 passed/0 failed/88 skipped last run; 13 vault + 5 backup vectors cross-validated).
- `masterkey` package importable; no GUI, network, clipboard, session-lock, database, or cloud module created by this feature.
- XDG base directory specification followed for all data paths.
- No outbound network connections; no cloud storage; no telemetry.
- Constitution principles I–VIII respected; no violations.

---

## Change History

| Version | Date | Change |
|---------|------|--------|
| `1` | 2026-12-04 | Initial research documentation; environment blockers and convergence findings for Phase 4 desktop application specification. |
