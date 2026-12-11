# Changelog

All notable changes to MasterKey are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project intends to use [Semantic Versioning](https://semver.org/spec/v2.0.0.html) once it
publishes releases. MasterKey has not published a release; the entries below describe the
unreleased source tree at package version `0.1.0`.

## [Unreleased]

### Added

- Two-secret deterministic password generation: master passphrase plus a 144-byte `MKEYFILE`
  v1 keyfile, Argon2id passphrase derivation, HKDF-SHA-256 subkeys, versioned generation
  labels, password policies, and committed test vectors (Feature 001).
- Encrypted local vault with AES-256-GCM, service profiles, persistent preferences, encrypted
  backup and restore, recovery candidates, migration boundaries, and a best-effort rollback
  marker under XDG storage (Feature 002).
- PySide6 desktop interface with keyfile creation, vault unlock, profile and policy editing,
  password generation and copy, backup/restore controls, idle locking, reveal timeout, and
  clipboard clearing (Feature 003).
- Repository documentation: installation and build guides under `docs/`, plus refreshed
  `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, and this changelog.
- SOURCE_DATE_EPOCH-aware Debian binary packaging recipe under `packaging/debian/` producing
  the `masterkey` (core library) and `masterkey-gui` (PySide6 interface) `.deb` packages with
  `dpkg-deb`, plus a tag-driven workflow that prepares a draft GitHub Release with combined
  SHA-256 checksums.
- Hash-pinned runtime and development dependency lock files and a GitHub Actions CI workflow
  (lint/type check, tests/coverage, dependency and secret scanning, and Debian packaging).
- Release signing tooling: `scripts/release-sign.sh` writes `SHA256SUMS` over the `.deb`,
  wheel, and sdist artifacts and creates or verifies a detached ASCII-armored
  `SHA256SUMS.asc` with a local GnuPG key. Non-interactive signing reads the passphrase from an
  environment variable and passes it to GnuPG over standard input, and the release workflow
  imports a signing key only when the `RELEASE_GPG_PRIVATE_KEY` secret is configured, verifies
  the signature and artifacts, and always removes the temporary keyring. `docs/build.md`,
  `docs/installation.md`, and `packaging/debian/README.md` document setup and user
  verification.

### Changed

- Project status recorded as Phase 5 — Testing and Distribution, pre-release source
  distribution at version `0.1.0`.
- Gate 1 closed: GitHub Actions run #2 (SHA `de90e6b`) passed the hash-checked install and all
  test, coverage, and vector gates; Feature 001 `T003` is complete.
- Gate 2 closed: independent cryptographic and source-code review findings `M-01`, `L-01`,
  `L-02`, and `DOC-01` remediated; `I-01`, `I-02`, and accepted design notes `ADN-01` through
  `ADN-05` formally accepted.
- CI installs pin `setuptools==84.2.1` because `pip-tools` requires it under
  `--require-hashes` in a clean CPython 3.12 environment.
- CI builds both `.deb` files only after lint, tests, coverage, and security jobs pass; the
  release workflow runs the same gates on `v*` tags before preparing draft artifacts.

### Security

- Session lock and keyfile replacement now close (best-effort zeroize) the passphrase buffer
  (`M-01`).
- UI settings writes use the durable atomic write path with file and directory `fsync`, mode
  `0600` (`L-01`).
- Documentation states the security model and its explicit limitations: best-effort memory
  zeroization, in-process nonce ledger, unauthenticated rollback marker, best-effort clipboard
  clearing, and no protection against a compromised operating system.

### Notes

- No release has been made. There is no published signed artifact, published Debian package,
  PPA, or PyPI publication. The signing tooling and optional workflow path are implemented, but
  no project key or keyring is committed and no signature has been produced. Debian builds are
  preview packages and do not embed an archive signature.
- MasterKey remains Linux-targeted, requires CPython 3.12.x with Unicode 15.0.0 tables, and
  requires PySide6, installed separately or via `python3-pyside6.qtwidgets`, for the desktop
  interface. Debian packages enforce the Python 3.12 constraint and are a preview of the
  packaging pipeline; Ubuntu 24.04 does not package PySide6, and newer releases ship newer
  Python.
- No generated password, passphrase, keyfile, vault, or backup is stored in this repository.
