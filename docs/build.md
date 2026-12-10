# Building, Testing, and Packaging MasterKey

This guide covers the development environment, the validation suite, and source
distribution/wheel builds. Installation for end users is in
[installation.md](installation.md).

## 1. Development environment

From the repository root:

```bash
python3.12 -m venv .venv
./.venv/bin/python -m pip install --require-hashes -r requirements-dev.txt
./.venv/bin/python -m pip install --no-deps --no-build-isolation -e .
```

`requirements-dev.txt` is a pip-tools lock file generated with `--generate-hashes`. It pins
the runtime dependencies, pytest and coverage, Ruff, strict Mypy, `pip-audit`,
`detect-secrets`, `pip-tools`, `build`, and the build tools (`setuptools==84.2.1`,
`wheel==0.48.0`). Every install must use `--require-hashes`; do not add `--trusted-host`,
disable hash checking, or hand-edit the lock file.

The approved interpreter is CPython `3.12.x` with Unicode `15.0.0`. `pyproject.toml` declares
`requires-python = ">=3.12,<3.13"`, and canonicalization rejects other Unicode tables at
runtime.

PySide6 is not part of the lock files. Install it separately in the same environment to run
the desktop application or the GUI tests locally. CI deliberately omits the GUI because
PySide6 is not a CI dependency.

## 2. Validation commands

Run all six from the repository root:

```bash
./.venv/bin/python -m compileall -q src tests
./.venv/bin/mypy src
./.venv/bin/pip-audit --requirement requirements.txt --requirement requirements-dev.txt
QT_QPA_PLATFORM=offscreen PYTHONPATH=src ./.venv/bin/pytest -q
./.venv/bin/ruff check src tests
./.venv/bin/ruff format --check .
```

Expected results: `compileall` prints nothing and exits `0`; Mypy reports no issues; pip-audit
reports no known vulnerabilities; pytest exits `0`; Ruff reports no lint errors and no
formatting changes.

Notes:

- `PYTHONPATH=src` lets the tests import the package without relying on the editable install;
  both are supported.
- `QT_QPA_PLATFORM=offscreen` avoids requiring a display. That is a test configuration only.
- `mypy src` on the whole tree includes the GUI. In an environment without PySide6, use the CI
  scope instead: `./.venv/bin/mypy --strict src/masterkey --exclude '^src/masterkey/gui($|/)'`.
- Do not weaken `filterwarnings = ["error"]`, `--strict-markers`, or `--strict-config` to make a
  test pass.

### Coverage gates

`pyproject.toml` sets branch coverage with `fail_under = 90` for `src/masterkey` (excluding
`src/masterkey/data/*`). CI adds stricter per-package gates:

| Gate | Scope | Threshold |
|---|---|---|
| Project coverage | `src/masterkey` excluding GUI | 90% lines |
| Cryptographic core | `crypto`, `policy`, `keyfile`, `generation` | 100% |
| Vault and backup | `vault`, `backup` | 100% lines and branches |

Do not modify these thresholds to accommodate new code. New behavior needs tests.

### Vector gate

Committed test vectors validate keyfile and vault compatibility:

```bash
PYTHONPATH=tests/vectors/tools ./.venv/bin/pytest \
  tests/unit/test_vault_vectors.py tests/vectors --no-cov
```

## 3. Building distributions

Build tools come from `requirements-dev.txt`. Because the pinned environment already contains
the approved `setuptools` and `wheel`, build without isolation so the build cannot silently
fetch different tool versions:

```bash
./.venv/bin/python -m build --no-isolation
```

Outputs:

```text
dist/masterkey-0.1.0-py3-none-any.whl
dist/masterkey-0.1.0.tar.gz
```

The command reads the version from `pyproject.toml`. Adjust paths if the version changes. To
send outputs elsewhere and keep the working tree clean:

```bash
./.venv/bin/python -m build --no-isolation --outdir /tmp/opencode/masterkey-dist
```

Inspect an artifact before distributing it:

```bash
./.venv/bin/python -m zipfile -l dist/masterkey-0.1.0-py3-none-any.whl
tar -tzf dist/masterkey-0.1.0.tar.gz | head -40
```

Verify that no keyfile, vault, backup, marker, lock, `.env`, test output, or personal data is
inside either artifact. The wheel contains the `masterkey` package and its `data/` files only.

### Packaging scope and limitations

- Version 1.0 packaging (signed releases, Debian packages, repository hosting) is **not
  implemented**. `python -m build` produces an unsigned local source distribution and wheel.
- The wheel is pure Python (`py3-none-any`) but the project is Linux-targeted; it is not
  tested on other platforms.
- Builds are not bit-for-bit reproducible across toolchains or timestamps. Published hashes
  must be recorded per artifact if artifacts are ever distributed.
- PySide6 is not bundled and is not declared as a project dependency. A wheel install does not
  provide the desktop interface until PySide6 is installed separately.
- Never publish an artifact built from a tree containing secrets or uncommitted test data.
  Run the secret scan in Section 4 first.

### Cleaning build output

```bash
rm -rf build dist src/*.egg-info
```

Adjust the `egg-info` path if setuptools reports a different directory. Do not delete `src/`
or the virtual environment as part of routine cleanup.

## 4. Continuous integration

`.github/workflows/ci.yml` runs on pushes to `main` and `feature/**`, on pull requests to
`main`, and on manual dispatch. It has three jobs on `ubuntu-24.04` with CPython 3.12:

| Job | Steps |
|---|---|
| Lint, format, and type check | `ruff format --check .`, `ruff check src tests`, `mypy --strict src/masterkey` excluding GUI |
| Tests and coverage | Runtime check for CPython 3.12 and Unicode 15.0.0; hash-checked install; unit/integration tests; 90% project gate; 100% core gate; 100% vault/backup gate; vector gate; coverage artifact upload |
| Dependency and secret scanning | `pip-audit --requirement requirements.txt`; `detect-secrets` baseline audit; `detect-secrets-hook` over tracked files |

CI installs with `python -m pip install --require-hashes -r requirements-dev.txt` followed by
`python -m pip install --no-deps --no-build-isolation -e .`. The `setuptools==84.2.1` pin
exists because `pip-tools` requires `setuptools` under `--require-hashes` in a clean CPython
3.12 environment; removing it breaks the install.

The secret-scan step excludes `.secrets.baseline` from the hook and separately rejects any
baseline entry that lacks an `is_secret` decision. A legitimate line-number shift requires a
reviewed baseline refresh in the same approved change.

## 5. Local quality rules

- `ruff format .` reformats in place; commit only formatting for code you are authorized to
  change.
- Mypy is strict, with `warn_unreachable` and `warn_unused_ignores`. Prefer fixing types over
  adding `# type: ignore`.
- Ruff enables `E`, `W`, `F`, `I`, `N`, `UP`, `B`, `S` (Bandit), `SIM`, `D` (Google
  docstrings), `PT`, and `RUF`. Test files relax docstring and assertion rules only.
- Dependencies are added only when justified, minimal, maintained, and GPL-3.0 compatible, and
  must be reflected in both `pyproject.toml` and the hash-checked lock files.

## 6. Reporting results

When reporting a validation run, include the exact commands, exit status, and relevant output
(for example the pytest summary line). Do not claim a check passed unless it was executed in
the approved environment. Validation does not authorize a commit; commits and pushes require
the explicit approval phrases documented in [CONTRIBUTING.md](../CONTRIBUTING.md).
