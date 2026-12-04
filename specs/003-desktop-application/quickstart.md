# Quickstart: PySide6 Desktop Application Validation

**Generated**: 2026-12-04

**Prerequisites** (for authoritative validation; offline validation possible without all tools):

- Python 3.12.x (T064 blocks CPython 3.14.4/Unicode 16.0.0)
- `argon2-cffi` package
- `pytest`, `coverage`, `ruff`, `mypy`, `pip-audit`, `detect-secrets`
- `masterkey` package installed from source (`pip install -e .` from repo root)

**Offline validation** (without all dev tools):

```bash
# 1. Verify source files parse OK
python3 -m compileall -q src/
# Expected: no output (exit code 0)

# 2. Verify spec.md has no [NEEDS CLARIFICATION] markers
grep -rn 'NEEDS CLARIFICATION' specs/003-desktop-application/spec.md || echo "No NEEDS CLARIFICATION markers found"

# 3. Verify checklist exists and is valid
cat specs/003-desktop-application/checklists/requirements.md || echo "Checklist missing"
## Remediation Notes (2026-12-04)

- Preference ranges (authoritative, `docs/vault-and-backup-spec.md`): `clipboard_clear_seconds` 0-3600 (default 30, 0 disables), `lock_timeout_seconds` 0-86400 (default 300, 0 disables), `reveal_timeout_seconds` 0-3600 (default 15, 0 requires manual hide).
- T064 and Feature 001 T003/T043/T055/T056 remain open environment blockers (CPython 3.14.4 / Unicode 16.0.0 vs approved CPython 3.12.x / Unicode 15.0.0; absent `argon2-cffi` and dev tools).
- Independent cryptographic and source-code security review remains pending before real-world credential use.

## Implementation Progress (2026-12-04)

- Phase 4 Step 3 started: T001-T034 code scaffolding executed in dependency order (GUI skeleton/adapters/views/controllers created).
- Offline check run: `python3 -m compileall -q src tests` (syntax compile). No GUI runtime executed.
- Blockers (open): PySide6 not installed (cannot launch/test GUI), argon2-cffi/pytest/coverage/ruff/mypy/pip-audit/detect-secrets absent, runtime CPython 3.14.4/Unicode 16.0.0 vs approved CPython 3.12.x/Unicode 15.0.0. T064 and Feature 001 T003/T043/T055/T056 remain open. Independent security review pending.
