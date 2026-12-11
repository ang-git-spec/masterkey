# Installing MasterKey

MasterKey is currently a **pre-release source distribution** (package version `0.1.0`). It is
not published on PyPI and has no published signed release artifact. Installation means creating
a local Python environment from this repository, or building the preview Debian packages. When
release artifacts exist, Section 9 explains how to verify their checksums and signature.

There are two paths: run from a cloned checkout in `./.venv` (Sections 2–5; no system-wide
install), or install locally built preview `.deb` packages (Section 6). The
[README interface preview](../README.md#interface-preview) shows the Vault, Profiles,
Backup/Restore, and Security Settings tabs with empty fields.

## 1. Prerequisites

| Requirement | Detail |
|---|---|
| Operating system | Linux; Ubuntu 24.04 LTS is the initial target |
| Python | CPython `>=3.12,<3.13` (validated on 3.12.16) |
| Unicode | `unicodedata.unidata_version == "15.0.0"` for identifier canonicalization |
| Desktop | PySide6 for the GUI, installed separately from the hash-pinned lock files |
| Build tools | Not required for normal use; needed only to build wheels/sdists |
| Network | Not required at runtime. Downloading pinned dependencies during installation normally needs network access or a local wheel cache |

MasterKey has no service, daemon, system package, or root requirement. Everything runs as the
invoking user.

Check the interpreter before installing:

```bash
python3.12 -c 'import sys, unicodedata; print(sys.version); print(unicodedata.unidata_version)'
```

Expected: a `3.12.x` version string and `15.0.0`. If the Unicode version differs, identifier
canonicalization raises `UnsupportedVersionError`; install a CPython build with the approved
Unicode tables instead of bypassing the check.

## 2. Create the environment

From the repository root:

```bash
python3.12 -m venv .venv
```

All commands below use `./.venv/bin/python`. Do not install MasterKey into the system Python.

## 3. Install dependencies

Runtime and development dependencies are hash-pinned in `requirements.txt` and
`requirements-dev.txt`. Both must be installed with `--require-hashes`; pip rejects any
artifact whose SHA-256 does not match.

### Development or validation environment (recommended; matches CI)

```bash
./.venv/bin/python -m pip install --require-hashes -r requirements-dev.txt
./.venv/bin/python -m pip install --no-deps --no-build-isolation -e .
```

`requirements-dev.txt` includes the pinned build tools (`setuptools`, `wheel`), the test and
coverage tools, Ruff, mypy, `pip-audit`, `detect-secrets`, and `pip-tools`. The
`--no-build-isolation` editable install therefore works without downloading build
requirements.

### Runtime-only environment

```bash
./.venv/bin/python -m pip install --require-hashes -r requirements.txt
./.venv/bin/python -m pip install --no-deps -e .
```

The runtime lock file contains only the cryptographic runtime dependencies (`argon2-cffi` and
`cryptography`, with their transitive dependencies). The editable install uses pip's default
build isolation, so pip must be able
to obtain the build requirements (`setuptools>=69`, `wheel`) from a local cache or an
approved package source.

Installing with `pip install masterkey` is not supported yet because no distribution is
published.

## 4. Desktop dependency (PySide6)

The PySide6 desktop interface is implemented under `src/masterkey/gui/`, but PySide6 is
deliberately **not** part of the hash-pinned runtime or development lock files. Install it in
the same virtual environment through your approved package source before launching the GUI
(version 6.12.1 was used for validation).

If PySide6 is absent, launching the application fails immediately with:

```text
RuntimeError: PySide6 is required to run the MasterKey desktop application.
```

There is no silent fallback, no bundled copy, and no automatic download. The core library
(everything outside `masterkey.gui`) works without PySide6, and CI runs Mypy and coverage
scoped away from the GUI for that reason.

## 5. Launch

```bash
./.venv/bin/python -m masterkey.gui.app
```

Equivalent programmatic entry point:

```python
from masterkey.gui import main

raise SystemExit(main())
```

The package does not define a console script for virtual-environment or wheel installs, so
there is no `masterkey` command on `PATH`. Only the `masterkey-gui` Debian package installs a
`/usr/bin/masterkey` launcher.

### First run

1. Start the application.
2. **Create Keyfile** writes a new 144-byte `MKEYFILE` record to the path you choose, with mode
   `0600`. The record embeds Argon2id parameters, a salt, key material, and two HMAC-SHA-256
   tags. The file is re-read and verified before creation reports success.
3. Create the vault with the same passphrase and keyfile. The vault is written atomically and
   the session unlocks.
4. On later starts, unlock with the passphrase and keyfile. Both secrets are mandatory.

Keep an independent copy of the keyfile. Losing either secret makes the vault and its backups
unrecoverable; there is no recovery key, escrow, or backdoor.

### Clipboard and locking defaults

UI preferences live in `$XDG_CONFIG_HOME/masterkey/ui-settings.json`:

| Setting | Default | Range | Effect of `0` |
|---|---|---|---|
| `clipboard_clear_seconds` | `30` | `0`-`3600` | Disables automatic clearing |
| `lock_timeout_seconds` | `300` | `0`-`86400` | Disables idle locking |
| `reveal_timeout_seconds` | `15` | `0`-`3600` | Requires manual hide |

Automatic clipboard clearing is best-effort: it clears only when the clipboard still contains
the copied password, and it cannot defeat clipboard managers or monitors that already captured
the value.

## 6. Install from Debian packages (preview)

Unsigned preview packages can be built with `packaging/debian/build-deb.sh` (see
[build.md](build.md#debian-binary-packages)). Two packages are produced:

- `masterkey` — core library, with no PySide6 dependency.
- `masterkey-gui` — desktop interface, launcher, desktop entry, and icon; depends on
  `python3-pyside6.qtwidgets`.

Install from a trusted local build after verifying checksums:

```bash
cd dist
sha256sum -c SHA256SUMS-deb
sudo apt install ./masterkey_0.1.0-1_all.deb ./masterkey-gui_0.1.0-1_all.deb
masterkey
```

Caveats:

- The packages enforce `python3 (>= 3.12, << 3.13)` to preserve the approved Unicode 15.0.0
  runtime behaviour.
- Ubuntu 24.04 provides Python 3.12 but does not package PySide6, so `masterkey-gui` cannot be
  installed there from distribution packages. Use the virtual-environment installation in
  Sections 2-4 on 24.04.
- Debian 13+ and recent Ubuntu releases package PySide6 but ship newer Python, so the current
  packages are a preview and are not installable there under the current runtime policy.
- The `.deb` uses distribution-provided `python3-argon2` and `python3-cryptography`, not the
  hash-pinned lock files. Versions can differ from the development environment; validate on
  the target release.
- Packages are not published in any Debian archive or PPA, and the recipe does not embed a
  Debian archive signature. Verify `SHA256SUMS-deb` and the source you built from. Release
  artifacts can additionally carry a detached GPG signature over `SHA256SUMS`; see Section 9.
- Removing the packages leaves vault, keyfile, backup, marker, and settings data untouched.

## 7. Storage locations and permissions

Paths follow the XDG base directory specification, with the documented home-directory
fallbacks.

| Environment variable | Fallback | MasterKey uses |
|---|---|---|
| `XDG_DATA_HOME` | `~/.local/share` | `masterkey/` vault, backups, lock, recovery copies |
| `XDG_STATE_HOME` | `~/.local/state` | `masterkey/last-seen.json` rollback marker |
| `XDG_CONFIG_HOME` | `~/.config` | `masterkey/ui-settings.json` UI preferences |

Under the data directory:

```text
masterkey/
├── vault.mkvault                        encrypted vault (0600)
├── vault.mkvault.bak                    previous vault, retained after each write
├── vault.mkvault.pre-restore            copy taken before a restore (when applicable)
├── vault.mkvault.pre-migration-v{N}     copy taken before a migration (when applicable)
├── vault.lock                           exclusive advisory lock (0600)
└── backups/                             encrypted backups (0700 directory, 0600 files)
```

Guarantees implemented by `src/masterkey/vault/storage.py`:

- Vault, backup, and marker directories are created with mode `0700`; vault, backup, keyfile,
  lock, marker, and settings files are written with mode `0600`. The UI configuration
  directory uses the process default permissions (typically `0755`) and its settings file
  contains no secrets.
- Every write uses a same-directory temporary file, file `fsync`, atomic rename, and directory
  `fsync`. Interrupted writes do not leave a partially written vault at the live path.
- The vault lock is an exclusive, non-blocking `fcntl.flock`, held across the full
  read-modify-write cycle. A second process receives a "vault in use" storage error rather
  than racing.
- Reads are size-bounded. Cleanup is limited to documented temporary file names.
- Permission and ownership warnings are surfaced, not silently ignored.

The rollback marker is unauthenticated and advisory. It warns when a vault generation is older
than the last accepted generation for the same vault identity, but it is not authenticated
rollback protection.

## 8. Upgrading

MasterKey does not auto-update and performs no network checks. To upgrade a source checkout:

1. Stop the application and confirm no session is open.
2. Update the working tree to the approved commit or tag.
3. Reinstall the pinned dependencies and the project:

   ```bash
   ./.venv/bin/python -m pip install --require-hashes -r requirements-dev.txt
   ./.venv/bin/python -m pip install --no-deps --no-build-isolation -e .
   ```

4. Run the validation commands in [build.md](build.md) before trusting the new version.

For a Debian installation, install the newly verified `.deb` files instead:

```bash
sudo apt install ./masterkey_0.1.0-1_all.deb ./masterkey-gui_0.1.0-1_all.deb
```

Vault format changes are versioned. Unsupported envelope versions are rejected rather than
guessed, and a pre-migration copy is retained before any migration. Do not downgrade across a
format change; older code refuses newer envelopes by design.

## 9. Verify release artifacts

A published release may contain the build outputs, `SHA256SUMS`, and a detached ASCII-armored
signature `SHA256SUMS.asc`. The signature proves that the checksum file came from the project
release key; the checksums bind those names and hashes to the downloaded archives.

1. Download every release asset into one directory, for example `masterkey-release/`.
2. Obtain the project's public key and its fingerprint from an independent channel, such as the
   project website or repository, not from the same release directory. Do not trust a key
   supplied beside the signature you are checking.
3. Import the key and confirm its fingerprint matches the published value:

   ```bash
   gpg --import masterkey-release-key.asc
   gpg --fingerprint "MasterKey release"
   ```

   Compare the 40-character fingerprint byte for byte. A key ID or short fingerprint is not
   sufficient; keys can be crafted with colliding short IDs.

4. Verify the signature over the checksum file:

   ```bash
   gpg --verify SHA256SUMS.asc SHA256SUMS
   ```

   A good result reports `Good signature` and the expected fingerprint. `gpg` may still warn
   that the key is not certified; with a fingerprint you confirmed independently, that warning
   concerns the OpenPGP web of trust, not this signature. A `BAD signature` or a different
   fingerprint means the file is not the reviewed release.

5. Check every artifact against the signed checksums:

   ```bash
   sha256sum -c SHA256SUMS
   ```

   Every listed file must report `OK`. Missing files and mismatches make `sha256sum` exit
   non-zero. Run the command from the directory that contains the artifacts.

The repository helper performs steps 4 and 5 together and can pin the expected fingerprint:

```bash
GNUPGHOME=/secure/masterkey-verify \
./scripts/release-sign.sh --dir masterkey-release --verify \
  --fingerprint <expected-40-character-fingerprint>
```

If a release has no `SHA256SUMS.asc`, the checksums alone detect corruption but do not prove
origin. Use an unsigned artifact only when you obtained its checksum through a channel you
already trust. The signature authenticates `SHA256SUMS`, not each archive individually, and it
does not protect against a compromised operating system or a tampered download of both files.

## 10. Removing MasterKey

Removing the virtual environment deletes only the code and its dependencies:

```bash
rm -rf .venv
```

For a Debian installation, remove the packages instead:

```bash
sudo apt remove masterkey-gui masterkey
```

Your vault, backups, keyfile, marker, and settings are **outside** the repository and are not
removed. Delete them explicitly only if you accept permanent data loss. File deletion is not a
secure erase on SSDs, copy-on-write filesystems, snapshots, or backups; MasterKey cannot make
erasure guarantees at the storage layer.

## 11. Troubleshooting

| Symptom | Cause and resolution |
|---|---|
| `Unsupported Unicode tables: ...; 15.0.0 is required` | The interpreter uses different Unicode data. Use CPython 3.12.x with Unicode 15.0.0. Do not patch the check. |
| `RuntimeError: PySide6 is required ...` | PySide6 is not installed in the active environment. Install it through the approved source. |
| `Unsupported CPython patch` | The interpreter is not CPython 3.12.x. Recreate the environment with `python3.12`. |
| Hash mismatch during install | A downloaded artifact does not match the lock file. Do not bypass `--require-hashes`; resolve the source or artifact integrity first. |
| "Vault in use" error | Another process holds the exclusive lock. Close the other instance and retry; do not delete `vault.lock` while a session is active. |
| Rollback warning | The vault generation is older than the marker for the same vault identity. Confirm the recovery source deliberately before proceeding. |
| Vault missing | MasterKey lists available recovery candidates (`.bak`, `.pre-restore`) and never substitutes one silently. |

## 12. Headless validation

The GUI tests run without a display:

```bash
QT_QPA_PLATFORM=offscreen PYTHONPATH=src ./.venv/bin/pytest -q
```

This is a test configuration, not a supported way to use the desktop application. See
[build.md](build.md) for the full validation and packaging workflow.
