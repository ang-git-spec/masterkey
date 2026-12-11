# Debian packaging for MasterKey

This directory contains a self-contained recipe that builds **unsigned** Debian binary
packages from the source tree with `dpkg-deb`. It performs no network access, installs no
packages, and vendors no Python libraries.

## Packages produced

| Package | Contents | Runtime dependencies |
|---|---|---|
| `masterkey` | Cryptographic core, keyfile, generation, policy, profiles, vault, and backup library under `/usr/lib/python3/dist-packages/masterkey/` | `python3 (>= 3.12)`, `python3-argon2`, `python3-cryptography` |
| `masterkey-gui` | `masterkey/gui/`, `/usr/bin/masterkey` launcher, desktop entry, and scalable icon | `masterkey (= version)`, `python3-pyside6.qtwidgets` |

Both packages are `Architecture: all`. The core and GUI are split so the core can be installed
on releases that do not package PySide6, and so the Qt dependency is not forced on library
users.

## Target releases

The packages use distribution-provided Python libraries rather than the hash-pinned virtual
environment. They also enforce the approved runtime gate through package dependencies:

- Both packages require `python3 (>= 3.12)` and `python3 (<< 3.13)` because MasterKey refuses
  identifier canonicalization when `unicodedata.unidata_version` is not `15.0.0`. CPython 3.12.x
  provides that Unicode version; newer distribution Pythons do not.
- `masterkey-gui` additionally needs `python3-pyside6.qtwidgets`.
- **Ubuntu 24.04** provides Python 3.12 but does not package PySide6, so the core package is
  installable there while the GUI package is not. Use the virtual-environment installation in
  [../../docs/installation.md](../../docs/installation.md) for the desktop application.
- **Debian 13+ and recent Ubuntu releases** package PySide6 but ship Python 3.13 or newer, so
  the current packages are not installable there until the approved runtime gate is updated.
- Consequently, these `.deb` files are a **preview of the packaging pipeline**, not a supported
  distribution for any current release. They exist so the packaging and release workflow can be
  reviewed, tested, and reused when the runtime support policy expands.
- Distribution versions can be older than the constraints in `pyproject.toml`. MasterKey uses
  only long-established `argon2-cffi` and `cryptography` APIs, but the packaged build is not
  covered by the hash-checked development lock files. Validate on the target release before
  relying on it.

## Build

Requirements: `bash`, `dpkg-deb`, `python3` (3.12+), `gzip`, GNU coreutils, and `git`
(optional, for reproducible timestamps).

```bash
./packaging/debian/build-deb.sh
```

Outputs in `dist/` (ignored by Git):

```text
dist/masterkey_0.1.0-1_all.deb
dist/masterkey-gui_0.1.0-1_all.deb
dist/SHA256SUMS-deb
```

The version comes from `pyproject.toml`; the Debian revision defaults to `1`. Override either:

```bash
DEB_REVISION=2 OUTPUT_DIR=/tmp/opencode/masterkey-deb ./packaging/debian/build-deb.sh
```

`SOURCE_DATE_EPOCH` defaults to the last commit timestamp and is applied to every staged file
and archive member. The build is root-owned via `dpkg-deb --root-owner-group` and does not
require `fakeroot`.

## Inspect and install

```bash
dpkg-deb --info dist/masterkey_0.1.0-1_all.deb
dpkg-deb --contents dist/masterkey_0.1.0-1_all.deb
dpkg-deb --contents dist/masterkey-gui_0.1.0-1_all.deb
sha256sum -c dist/SHA256SUMS-deb
```

Install only from a build you trust:

```bash
sudo apt install ./dist/masterkey_0.1.0-1_all.deb ./dist/masterkey-gui_0.1.0-1_all.deb
masterkey
```

Remove:

```bash
sudo apt remove masterkey-gui masterkey
```

Removing the packages does not remove the user's XDG data. The vault, backups, keyfile,
marker, and UI settings are created at runtime under `$XDG_DATA_HOME`, `$XDG_STATE_HOME`, and
`$XDG_CONFIG_HOME` with the application's own `0700`/`0600` controls. See
[../../docs/vault-and-backup-spec.md](../../docs/vault-and-backup-spec.md).

## Safety properties

- No passphrase, keyfile, vault, backup, marker, lock file, `.env`, test output, or build-host
  path is staged. The script fails if a forbidden artifact appears.
- `__pycache__` directories and bytecode are removed before packaging.
- Package files are normalized to `root:root`, directories `0755`, regular files `0644`, and
  the launcher `0755`.
- The launcher executes `/usr/bin/python3 -m masterkey.gui.app`; it does not invoke a virtual
  environment, download anything, or read a configuration file at package-build time.
- The package contains no maintainer scripts and no conffiles. It does not create system-wide
  mutable state.

## Recipe scope

This is a binary-only recipe using `dpkg-deb`. It does not use `debhelper` or `dh_python3`, so
Python modules are imported from source and bytecode is not precompiled at install time. A
future Debian source package should add `debhelper`, `dh_python3`, and a full `debian/`
directory. The file layout and dependency metadata here are intended to remain compatible with
that transition.

## Signing and release status

`scripts/release-sign.sh` generates a combined `SHA256SUMS` over the `.deb`, wheel, and sdist
artifacts. When a GnuPG key is available it also creates and verifies a detached,
ASCII-armored `SHA256SUMS.asc`. The release workflow includes both files in a **draft** GitHub
Release for manual review and publication.

```bash
# Checksums only
./scripts/release-sign.sh --dir dist

# Sign with an offline key; the passphrase is read from the environment
GNUPGHOME=/secure/masterkey-gnupg \
MASTERKEY_GPG_KEY_ID=<fingerprint> \
MASTERKEY_GPG_PASSPHRASE='<passphrase>' \
./scripts/release-sign.sh --dir dist --sign --fingerprint <fingerprint>

# Verify a downloaded release
GNUPGHOME=/secure/masterkey-verify \
./scripts/release-sign.sh --dir dist --verify --fingerprint <fingerprint>
```

The passphrase is passed to GnuPG over standard input with `--pinentry-mode loopback`; it is
never accepted as an argument or printed. Unprotected keys work without it. See
[installation.md](../../docs/installation.md#9-verify-release-artifacts) for the step-by-step
user verification flow.

### CI signing secrets

| Secret | Required | Purpose |
|---|---|---|
| `RELEASE_GPG_PRIVATE_KEY` | to sign | ASCII-armored private key |
| `RELEASE_GPG_PASSPHRASE` | if protected | Key passphrase |
| `RELEASE_GPG_KEY_ID` | recommended | Key ID or fingerprint to select |
| `RELEASE_GPG_FINGERPRINT` | recommended | Fingerprint that signing and verification must match |

The `draft-release` job imports the private key into a `0700` directory under `RUNNER_TEMP`,
signs and verifies `SHA256SUMS`, removes the keyring, and kills `gpg-agent` even on failure.
Without `RELEASE_GPG_PRIVATE_KEY`, the job creates an unsigned draft and emits a warning.

### Signing limitations

- The detached signature authenticates `SHA256SUMS`, not each archive individually;
  `sha256sum -c` then binds the checksums to the artifacts.
- The `.deb` archives contain only `debian-binary`, `control.tar.*`, and `data.tar.*`; no
  `_gpgorigin` member is embedded.
- Checksums without a valid signature provide integrity but not authenticity. Users must
  confirm the signing fingerprint through an independent channel.
- Debian archive or PPA signing with `debsign`, and Sigstore `cosign` keyless provenance, remain
  future options; neither is configured.
- Publishing the draft requires an authenticated GitHub CLI (`gh`) and project-owner action.

The maintainer address in the control files (`masterkey@localhost`) is an intentional
placeholder for local builds. Replace it with the project's real Debian maintainer address
before any public upload.

## Validation performed by CI

The `package-deb` job in `.github/workflows/ci.yml` runs after the lint/type, test/coverage, and
security jobs succeed. It builds both packages, prints their metadata and contents, runs
`sha256sum -c`, and uploads them as the `debian-packages` artifact. The release workflow does
the same on a `v*` tag and prepares the draft release.
