# MasterKey

MasterKey is a local-first, open-source, deterministic password generator and encrypted vault
for Linux desktops. It derives passwords from two independent secrets:

1. a master passphrase remembered by the user, and
2. an independently generated 144-byte binary keyfile containing 256 bits of key material.

Both secrets are mandatory. The same secrets, service profile, and algorithm version always
produce the same password, so MasterKey never stores generated passwords. The desktop
interface is built with PySide6; the cryptographic and policy core does not import GUI code.

MasterKey operates entirely offline. It does not require cloud services, subscriptions,
external authentication, Internet connectivity, or third-party password storage, and it
contains no telemetry or network calls.

## Project status

**Phase 5 — Testing and Distribution.** The project is a pre-release source distribution at
package version `0.1.0`. Features 001 (two-secret password generation), 002 (encrypted vault,
profiles, encrypted backup, restore, recovery, and migration boundaries), and 003 (PySide6
desktop interface) are implemented under `src/masterkey/` and covered by automated tests.

- **Gate 1 — complete.** GitHub Actions run #2
  ([48407292294](https://github.com/ang-git-spec/masterkey/actions/runs/48407292294), SHA
  `de90e6b`) passed the hash-checked install and every test, coverage, and vector gate.
  Feature 001 `T003` is recorded complete.
- **Gate 2 — complete.** The formal independent cryptographic and source-code security review
  was completed; findings `M-01`, `L-01`, `L-02`, and `DOC-01` were remediated, informational
  findings `I-01`/`I-02` and accepted design notes `ADN-01` through `ADN-05` were formally
  accepted. Details and evidence are recorded in [PROJECT_PROGRESS.md](PROJECT_PROGRESS.md).
- **Packaging and signing recipes, no published release.** Debian (`.deb`) and Python artifact
  recipes exist, along with optional detached GPG signing (`scripts/release-sign.sh`) and a
  tag-driven draft-release workflow. No signed release has been published, and there is no
  published Debian package, PPA, or PyPI publication.

Gate 2 sign-off records that the review is complete and its findings are resolved or
accepted; it is not a guarantee that the software is free of defects. Read
[SECURITY.md](SECURITY.md) for the security model and its explicit limitations before
protecting real credentials.

## Interface preview

The desktop interface is locked by default and requires both the master passphrase and the
keyfile before it shows vault content. These screenshots were captured with empty fields; they
contain no passphrase, keyfile, generated password, profile, path, or personal data.

| Vault | Profiles |
|---|---|
| ![Vault tab with locked status and blank passphrase, keyfile, and password fields](docs/screenshots/vault-tab.png) | ![Profiles tab with an empty profile list and blank service and account fields](docs/screenshots/profiles-tab.png) |

| Backup / Restore | Security Settings |
|---|---|
| ![Backup tab with blank backup and keyfile export paths](docs/screenshots/backup-tab.png) | ![Security tab showing default clipboard, lock, and reveal timeouts](docs/screenshots/security-tab.png) |

## Supported environment

- Linux, with Ubuntu 24.04 LTS as the initial target. Debian binary packaging is available as a
  preview; the packages require CPython 3.12.x, and the GUI package also requires a release
  that ships PySide6 as `python3-pyside6.qtwidgets`.
- CPython `>=3.12,<3.13`; validation is authoritative on CPython 3.12.16 with Unicode 15.0.0
  tables.
- PySide6 for the desktop interface. PySide6 is a separately installed desktop dependency and
  is not part of the hash-pinned runtime or development lock files.

Identifier canonicalization refuses to run when `unicodedata.unidata_version` differs from
the approved `15.0.0`, so Unicode tables cannot drift unnoticed. Other core modules do not
perform that check themselves.

## Installation and usage

### Option 1 — Clone and run in `./.venv` (recommended for `0.1.0`)

This mode needs no system-wide installation and keeps the code inside the checkout:

```bash
python3.12 -m venv .venv
./.venv/bin/python -m pip install --require-hashes -r requirements.txt
./.venv/bin/python -m pip install --no-deps --no-build-isolation -e .

# Install PySide6 in the same environment through your approved source, then launch
./.venv/bin/python -m masterkey.gui.app
```

The GUI refuses to start with a clear error if PySide6 is missing instead of falling back
silently. `from masterkey.gui import main` is the equivalent programmatic entry point.

Runtime data stays outside the repository under the XDG directories, by default
`~/.local/share/masterkey` for the vault, backups, lock, and recovery copies. Choose the keyfile
path and backup destination yourself, preferably on a separate encrypted volume, so they are
never written into the checkout. Back up the keyfile independently: without it, the vault
cannot be unlocked.

### Option 2 — Debian package (preview, built locally)

```bash
./packaging/debian/build-deb.sh
cd dist && sha256sum -c SHA256SUMS-deb
sudo apt install ./masterkey_0.1.0-1_all.deb ./masterkey-gui_0.1.0-1_all.deb
masterkey
```

- No Debian package is published. These are local preview builds from this repository; no
  Debian archive, PPA, or Debian archive signature is configured.
- `masterkey` depends on `python3 (>= 3.12)`, `python3 (<< 3.13)`, `python3-argon2`, and
  `python3-cryptography`. The Python constraint enforces the approved Unicode 15.0.0 runtime.
- `masterkey-gui` additionally requires `python3-pyside6.qtwidgets`. Ubuntu 24.04 provides
  Python 3.12 but does not package PySide6, so the GUI package is not installable there; use
  Option 1 on 24.04. Debian 13+ and newer Ubuntu releases ship PySide6 with a newer Python,
  outside the current runtime policy.
- Distribution libraries can differ from the hash-pinned development versions. Validate on the
  target release.

### Verify release artifacts

When release artifacts and signed checksums are available, confirm the signing key's
40-character fingerprint through an independent channel, then run:

```bash
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum -c SHA256SUMS
```

The signature authenticates `SHA256SUMS`, not each archive individually, and `sha256sum` binds
those checksums to the downloaded files. Checksums without a valid signature provide integrity
but not authenticity. No signed release has been published yet; the signing and verification
tooling is `scripts/release-sign.sh`. See
[docs/installation.md](docs/installation.md#9-verify-release-artifacts) for the full
step-by-step flow, storage permissions, upgrade/uninstall cautions, and Debian package caveats.

## Local data and permissions

MasterKey stores data under the XDG base directories:

| Path | Contents |
|---|---|
| `$XDG_DATA_HOME/masterkey/vault.mkvault` | Encrypted vault (default `~/.local/share/...`) |
| `$XDG_DATA_HOME/masterkey/vault.mkvault.bak` | Previous vault retained after each write |
| `$XDG_DATA_HOME/masterkey/vault.mkvault.pre-restore` | Copy taken before a restore |
| `$XDG_DATA_HOME/masterkey/vault.mkvault.pre-migration-v{N}` | Copy taken before a migration |
| `$XDG_DATA_HOME/masterkey/backups/` | Encrypted backups |
| `$XDG_DATA_HOME/masterkey/vault.lock` | Exclusive advisory lock file |
| `$XDG_STATE_HOME/masterkey/last-seen.json` | Best-effort rollback warning marker |
| `$XDG_CONFIG_HOME/masterkey/ui-settings.json` | UI preferences (clipboard/lock/reveal) |

Directories are created with mode `0700` for the vault, backup, and marker roots; vault,
backup, keyfile, lock, marker, and settings files are written with mode `0600`. The UI
configuration directory is created with the process default permissions (typically `0755`);
its `ui-settings.json` is mode `0600` and contains no secrets. Every write uses a
same-directory temporary file, a file `fsync`, an atomic rename, and a directory `fsync`. The
vault lock is an exclusive, non-blocking `fcntl.flock` held across the full read-modify-write
cycle; contention returns a "vault in use" storage error instead of corrupting state. The
previous vault copy and pre-restore/pre-migration copies are never removed automatically.

## Build, test, and validate

```bash
./.venv/bin/python -m compileall -q src tests
./.venv/bin/mypy src
./.venv/bin/pip-audit --requirement requirements.txt --requirement requirements-dev.txt
QT_QPA_PLATFORM=offscreen PYTHONPATH=src ./.venv/bin/pytest -q
./.venv/bin/ruff check src tests
./.venv/bin/ruff format --check .
```

Packaging with `python -m build` or `./packaging/debian/build-deb.sh`, coverage gates, CI
jobs, and the draft-release workflow are in [docs/build.md](docs/build.md).

## Security boundaries

MasterKey is designed to fail closed and to keep secrets out of logs, diagnostics,
configuration, and source control. It also has documented boundaries that no documentation
claim should overstate:

- Passphrase and key buffer overwrites are best-effort. Python copies, swap, hibernation,
  core dumps, and crash reporters are outside the guarantee.
- Reuse of AES-256-GCM nonces is guarded only within a single process by an in-memory ledger.
  Cross-process encryption with the same key is not permitted, and nonce uniqueness relies on
  a 96-bit CSPRNG.
- The rollback marker is unauthenticated and advisory. A local attacker can alter or delete
  it; it is not rollback protection.
- Automatic clipboard clearing is best-effort and clears only when the clipboard still holds
  the copied password. Clipboard managers and monitors can retain a copy.
- MasterKey does not claim protection against a compromised operating system, malware,
  keyloggers, screen capture, memory forensics, or an attacker who knows both secrets.

[SECURITY.md](SECURITY.md) states the full policy and limitations; the design rationale is in
[docs/threat-model.md](docs/threat-model.md).

## Repository layout

```text
src/masterkey/     Cryptographic core, vault, backup, generation, policy, and PySide6 GUI
tests/             Unit, integration, GUI, vector, and fault-injection tests
docs/              Architecture, cryptography, threat model, storage specs, and UI screenshots
packaging/debian/  Debian binary packaging recipe and metadata
scripts/           Release checksum and detached GPG signing helper
specs/             GitHub Spec Kit feature artifacts (001, 002, 003)
.github/           CI, Debian packaging, and release workflows
```

## Documentation

- [Installation guide](docs/installation.md)
- [Build, test, and packaging guide](docs/build.md)
- [Debian packaging recipe](packaging/debian/README.md)
- [Security policy](SECURITY.md)
- [Contributing guide](CONTRIBUTING.md)
- [Project specification](PROJECT_SPEC.md)
- [Development progress and gate evidence](PROJECT_PROGRESS.md)
- [Cryptographic architecture](docs/cryptographic-architecture.md)
- [Password generation specification](docs/password-generation-spec.md)
- [Threat model](docs/threat-model.md)
- [Vault, backup, and migration specification](docs/vault-and-backup-spec.md)
- [Feature 001 specification](specs/001-two-secret-password-generation/spec.md)
- [Feature 002 specification](specs/002-encrypted-vault-backup/spec.md)
- [Feature 003 specification](specs/003-desktop-application/spec.md)

## Contributing

Contributions follow an approval-gated, specification-first workflow with strict
secret-handling rules. Read [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md)
before opening a change. Notable behavior changes must update the affected specifications,
documentation, and progress records in the same approved task.

## License

MasterKey is free software licensed under the GNU General Public License, version 3 only
(`GPL-3.0-only`). The full text is in [LICENSE](LICENSE). There is no warranty, to the extent
permitted by law.
