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
- Hash-pinned runtime and development dependency lock files and a three-job GitHub Actions CI
  workflow (lint/type check, tests/coverage, dependency and secret scanning).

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

### Security

- Session lock and keyfile replacement now close (best-effort zeroize) the passphrase buffer
  (`M-01`).
- UI settings writes use the durable atomic write path with file and directory `fsync`, mode
  `0600` (`L-01`).
- Documentation states the security model and its explicit limitations: best-effort memory
  zeroization, in-process nonce ledger, unauthenticated rollback marker, best-effort clipboard
  clearing, and no protection against a compromised operating system.

### Notes

- No release has been made. There is no signed artifact, Debian package, or PyPI publication.
- MasterKey remains Linux-targeted, requires CPython 3.12.x with Unicode 15.0.0 tables, and
  requires PySide6, installed separately, for the desktop interface.
- No generated password, passphrase, keyfile, vault, or backup is stored in this repository.
