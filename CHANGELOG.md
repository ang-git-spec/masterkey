# Changelog

All notable changes to MasterKey are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project intends to use [Semantic Versioning](https://semver.org/spec/v2.0.0.html) once it
publishes releases.

## [Unreleased]

### Added

- Initial repository documentation: `README.md`, `LICENSE`, `SECURITY.md`,
  `CONTRIBUTING.md`, and `CHANGELOG.md`.
- Project specification, progress record, development workflow, and operating instructions.
- Threat model, cryptographic architecture, password generation specification, and vault,
  backup, and migration specification under `docs/`.
- Feature 001 specification for two-secret password generation, plus its plan, research,
  data model, core API and format contracts, quickstart validation guide, security
  checklist, and task list under `specs/001-two-secret-password-generation/`.

### Changed

- Project status recorded as Phase 2 — Specifications and Security Architecture.
- Feature 001 analysis remediation aligned requirements, plan, data model, contracts,
  checklists, and tasks.

### Security

- Documented the security model, explicit limitations, and the pending independent security
  review.

### Notes

- No application code has been written. Implementation is not authorized until the Feature
  001 plan, security checklist, and tasks are approved.
- No release has been made. No generated password, keyfile, vault, or other secret is stored
  in this repository.
