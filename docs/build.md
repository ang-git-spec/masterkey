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

### Debian binary packages

`packaging/debian/build-deb.sh` builds two unsigned architecture-independent `.deb` files with
`dpkg-deb`; it needs no debhelper, fakeroot, or network access:

```bash
./packaging/debian/build-deb.sh
```

Outputs in `dist/` (ignored by Git):

```text
dist/masterkey_0.1.0-1_all.deb       core library
dist/masterkey-gui_0.1.0-1_all.deb   PySide6 interface, launcher, desktop entry
dist/SHA256SUMS-deb
```

The version comes from `pyproject.toml`; `DEB_REVISION` (default `1`), `OUTPUT_DIR`, and
`SOURCE_DATE_EPOCH` are overridable. The script stages only `src/masterkey/`, removes
`__pycache__` and bytecode, rejects keyfile/vault/secret artifacts, normalizes ownership and
modes (`0755` directories, `0644` files, `0755` launcher), and applies the reproducible
timestamp to every archive member.

Inspect and verify before installing:

```bash
dpkg-deb --info dist/masterkey_0.1.0-1_all.deb
dpkg-deb --contents dist/masterkey-gui_0.1.0-1_all.deb
cd dist && sha256sum -c SHA256SUMS-deb
```

Package split and targets:

- `masterkey` depends on `python3 (>= 3.12)`, `python3 (<< 3.13)`, `python3-argon2`, and
  `python3-cryptography`; it contains no GUI files and no PySide6 dependency.
- `masterkey-gui` depends on `masterkey (= version)` and `python3-pyside6.qtwidgets`.
- The Python constraint enforces the approved Unicode 15.0.0 runtime gate. Ubuntu 24.04
  provides CPython 3.12 but does not package PySide6; Debian 13+ and recent Ubuntu releases
  package PySide6 but ship newer Python. The current `.deb` files are therefore a preview of
  the packaging pipeline, and the virtual-environment installation remains the supported GUI
  route on 24.04.
- Distribution libraries can be older than the hash-pinned development versions. The `.deb`
  build is not covered by `--require-hashes`; validate on the target release before use.
- Packages are not uploaded to a Debian archive or PPA. See
  [packaging/debian/README.md](../packaging/debian/README.md).

### Release checksums and signing

`scripts/release-sign.sh` writes `SHA256SUMS` for the release artifacts and, when a GnuPG key
is available, a detached ASCII-armored `SHA256SUMS.asc`. It includes only `*.deb`, `*.whl`, and
`*.tar.gz` files, sorted by name, so build notes and other files in the directory are ignored:

```bash
# Checksums only
./scripts/release-sign.sh --dir dist

# Sign with a local offline key (the passphrase is read from the environment)
GNUPGHOME=/secure/masterkey-gnupg \
MASTERKEY_GPG_KEY_ID=<fingerprint> \
MASTERKEY_GPG_PASSPHRASE='<passphrase>' \
./scripts/release-sign.sh --dir dist --sign --fingerprint <fingerprint>

# Verify a downloaded release without regenerating checksums
GNUPGHOME=/secure/masterkey-verify \
./scripts/release-sign.sh --dir dist --verify --fingerprint <fingerprint>
```

Options and environment:

| Setting | Option | Environment | Purpose |
|---|---|---|---|
| Artifact directory | `--dir` | `ARTIFACT_DIR` | Inputs; defaults to `dist/` |
| Output directory | `--output` | — | Where to write `SHA256SUMS` and `.asc`; defaults to `--dir` |
| Signing key | `--key` | `MASTERKEY_GPG_KEY_ID` | Key ID, fingerprint, or UID |
| Required fingerprint | `--fingerprint` | `MASTERKEY_GPG_FINGERPRINT` | Signing/verification identity pin |
| GnuPG home | `--gpg-home` | `GNUPGHOME` | Isolated keyring location |
| Passphrase variable | `--passphrase-env` | `MASTERKEY_GPG_PASSPHRASE_ENV` | Names the variable to read; defaults to `MASTERKEY_GPG_PASSPHRASE` |

The passphrase is never accepted as an argument. When set, it is passed to GnuPG over standard
input with `--pinentry-mode loopback --passphrase-fd 0`, so it does not appear in the process
list; the script does not print or log it. Without a passphrase, signing only works for an
unprotected key. `--sign` writes the checksums, signs them, then verifies the signature and
every listed artifact. `--verify` never regenerates `SHA256SUMS`; it fails on a bad signature,
a fingerprint mismatch, a missing artifact, or a checksum mismatch.

The signature authenticates `SHA256SUMS`, not each archive individually. Users bind the
checksums to the artifacts with `sha256sum -c SHA256SUMS`. Signing keys, keyrings, and
passphrases must stay outside the repository; use an offline key and an independent channel to
publish its fingerprint. See
[installation.md](installation.md#9-verify-release-artifacts) for the user verification flow.

### Packaging scope and limitations

- Python artifacts and `.deb` files are unsigned local builds unless `scripts/release-sign.sh`
  is run with a project key. No PyPI publication, Debian archive, PPA, or signed repository is
  configured. The release workflow creates a draft GitHub Release for manual review.
- The wheel is pure Python (`py3-none-any`) and the `.deb` packages are `Architecture: all`,
  but the project is Linux-targeted; neither is tested on other platforms.
- Builds are not guaranteed bit-for-bit reproducible across toolchains. The Debian recipe
  honors `SOURCE_DATE_EPOCH`, and every artifact set records SHA-256 checksums.
- PySide6 is not bundled. A wheel install does not provide the desktop interface until
  PySide6 is installed separately, and the GUI `.deb` requires `python3-pyside6.qtwidgets`.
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
`main`, and on manual dispatch. It has four jobs on `ubuntu-24.04` with CPython 3.12:

| Job | Steps |
|---|---|
| Lint, format, and type check | `ruff format --check .`, `ruff check src tests`, `mypy --strict src/masterkey` excluding GUI |
| Tests and coverage | Runtime check for CPython 3.12 and Unicode 15.0.0; hash-checked install; unit/integration tests; 90% project gate; 100% core gate; 100% vault/backup gate; vector gate; coverage artifact upload |
| Dependency and secret scanning | `pip-audit --requirement requirements.txt`; `detect-secrets` baseline audit; `detect-secrets-hook` over tracked files |
| Build Debian packages | Runs only after the other three jobs pass; builds both `.deb` files, prints metadata and contents, verifies `SHA256SUMS-deb`, uploads the `debian-packages` artifact |

CI installs with `python -m pip install --require-hashes -r requirements-dev.txt` followed by
`python -m pip install --no-deps --no-build-isolation -e .`. The `setuptools==84.2.1` pin
exists because `pip-tools` requires `setuptools` under `--require-hashes` in a clean CPython
3.12 environment; removing it breaks the install.

The secret-scan step excludes `.secrets.baseline` from the hook and separately rejects any
baseline entry that lacks an `is_secret` decision. A legitimate line-number shift requires a
reviewed baseline refresh in the same approved change.

### Release workflow

`.github/workflows/release.yml` runs only for tags matching `v*`. It:

1. verifies the tag equals `v<version from pyproject.toml>`;
2. repeats the CPython/Unicode check, hash-checked install, Ruff, strict Mypy, `pip-audit`,
   coverage gates, and vector gate;
3. builds the wheel, sdist, and both `.deb` packages;
4. downloads all artifacts, writes a combined `SHA256SUMS`, and, when signing secrets are
   configured, creates and verifies `SHA256SUMS.asc` before creating or updating a **draft**
   GitHub Release with generated notes.

Signing is optional but recommended. It runs only when the `RELEASE_GPG_PRIVATE_KEY` secret is
set. The job imports that key into a `0700` directory under `RUNNER_TEMP`, uses the passphrase
from `RELEASE_GPG_PASSPHRASE` over standard input, enforces `RELEASE_GPG_FINGERPRINT` when
provided, verifies the detached signature and every artifact, and always kills `gpg-agent` and
deletes the temporary keyring. Without the private key, the job creates an unsigned draft and
emits a warning; it also fails if signing was requested but `SHA256SUMS.asc` is missing.

The final job refuses to modify an already published release. Publishing the draft is a manual
project-owner action. No Debian archive or PyPI upload occurs. See
[release signing setup](#release-checksums-and-signing) for the local commands and
[installation.md](installation.md#9-verify-release-artifacts) for user verification.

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
