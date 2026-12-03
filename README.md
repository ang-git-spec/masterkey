# MasterKey

MasterKey is a local-first, open-source, deterministic password generator for Linux. It
derives a password from two independent secrets:

1. a master passphrase remembered by the user, and
2. an independently generated random keyfile containing at least 256 bits of cryptographic
   randomness.

Both secrets are mandatory. The same inputs, service profile, and algorithm version always
produce the same password, so MasterKey does not need to store generated passwords.

## Project status

**Phase 2 — Specifications and Security Architecture (in progress).**

- The Feature 001 specification (two-secret password generation) is approved.
- The plan, research, data model, contracts, quickstart, security checklist, and task list
  are created and under review.
- **No application code exists yet.** Implementation is not authorized until the plan,
  checklist, and tasks are approved.
- **Independent security review is pending.** MasterKey has not been reviewed by an
  independent cryptographic or source-code auditor and must not be used for real
  credentials until that review is complete.

## Scope of version 1.0

Version 1.0 is planned to include:

- Two-secret authentication using a master passphrase and a versioned binary keyfile.
- Deterministic password generation with explicit, versioned algorithms.
- Password policies: length, character categories, excluded characters, and minimum counts.
- An encrypted local vault, service profiles, and encrypted backup and recovery.
- A PySide6 desktop interface.
- Automated testing, committed test vectors, and security documentation.

MasterKey does not require cloud services, subscriptions, external authentication, Internet
connectivity, or third-party password storage.

## Supported platform

- Ubuntu 24.04 LTS (x86_64 and arm64); Debian-based packaging is planned.
- CPython 3.12.x with Unicode 15.0.0 tables for the core library.
- PySide6 for the desktop interface (later feature).

The core refuses to operate when the runtime Unicode version differs from the approved
Unicode 15.0.0 tables, because canonicalization and case-folding must not drift.

## Repository layout

```text
AGENTS.md                  Operating instructions for the development agent
AI_WORKFLOW.md             Development workflow
PROJECT_SPEC.md            Project specification
PROJECT_PROGRESS.md        Current phase, validation, and commit history
docs/                      Architecture, cryptography, threat model, and specifications
specs/                     GitHub Spec Kit feature artifacts
src/masterkey/             Core library (no application code yet)
tests/                     Unit, integration, and committed vector tests (none yet)
```

Feature 001 artifacts live in
[`specs/001-two-secret-password-generation/`](specs/001-two-secret-password-generation/).

## Documentation

- [Project specification](PROJECT_SPEC.md)
- [Development progress](PROJECT_PROGRESS.md)
- [Cryptographic architecture](docs/cryptographic-architecture.md)
- [Password generation specification](docs/password-generation-spec.md)
- [Threat model](docs/threat-model.md)
- [Vault, backup, and migration specification](docs/vault-and-backup-spec.md)
- [Feature 001 specification](specs/001-two-secret-password-generation/spec.md)
- [Feature 001 plan](specs/001-two-secret-password-generation/plan.md)
- [Feature 001 quickstart validation guide](specs/001-two-secret-password-generation/quickstart.md)

## Building and testing

No build or test commands are available yet because no application code has been written.
The planned validation sequence is documented in the
[Feature 001 quickstart](specs/001-two-secret-password-generation/quickstart.md). Once the
implementation is approved, the core will be validated with Pytest, Ruff, mypy in strict
mode, `pip-audit`, and `detect-secrets` on CPython 3.12.

## Security

MasterKey is not yet suitable for protecting real credentials. Read [SECURITY.md](SECURITY.md)
for the security model, reporting guidance, and explicit limitations. MasterKey does not
claim protection against a compromised operating system, malware, keyloggers, clipboard
monitors, or similar threats.

## Contributing

Contribution rules, the approval-gated workflow, and the secret-handling policy are in
[CONTRIBUTING.md](CONTRIBUTING.md). Significant work follows the GitHub Spec Kit workflow
described in [AGENTS.md](AGENTS.md).

## License

MasterKey is licensed under the GNU General Public License, version 3. See [LICENSE](LICENSE).
