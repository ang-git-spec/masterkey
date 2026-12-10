# Security Policy

## Project status and security review

MasterKey is in **Phase 5 — Testing and Distribution** as a pre-release source distribution
(package version `0.1.0`). Features 001 (two-secret password generation), 002 (encrypted vault,
profiles, encrypted backup, restore, recovery, and migration boundaries), and 003 (PySide6
desktop interface) are implemented and validated in the approved CPython 3.12 / Unicode 15.0.0
environment.

Two pre-release gates were tracked:

- **Gate 1 — CI evidence: complete.** GitHub Actions run #2
  ([48407292294](https://github.com/ang-git-spec/masterkey/actions/runs/48407292294), SHA
  `de90e6b`) passed the hash-checked install and every test, coverage, vector, and secret-scan
  gate.
- **Gate 2 — independent cryptographic and source-code security review: complete.** The
  review findings were resolved or formally accepted:
  - `M-01` (Medium): passphrase not zeroized on session lock or keyfile replacement —
    remediated in `src/masterkey/vault/service.py`.
  - `L-01` (Low): UI settings write lacked `fsync` — remediated with the durable atomic write
    path in `src/masterkey/gui/services/settings_service.py`.
  - `L-02` (Low): keyfile export durability — confirmed the existing atomic write fsyncs file
    and directory.
  - `DOC-01`: documentation precision — remediated.
  - `I-01`, `I-02`, and accepted design notes `ADN-01` through `ADN-05` were acknowledged by
    the project owner as documented, accepted boundaries.

Evidence, commit references, and test names are recorded in
[PROJECT_PROGRESS.md](PROJECT_PROGRESS.md).

Gate 2 sign-off means the review was performed and its findings are closed. It is **not** a
guarantee that the software is defect-free, not a certification, and not a substitute for
reviewing future changes. Security-relevant changes still require review.

## Supported versions

No version has been released. There is no signed release artifact, Debian package, or PyPI
distribution, and no long-term support branch.

| Version | Support |
|---|---|
| `main` source tree, package `0.1.0` | Security fixes are applied here; no backports |
| Any older commit | Unsupported |

The approved environment is Linux (Ubuntu 24.04 LTS target) with CPython `3.12.x` and Unicode
`15.0.0` tables. Other interpreters and Unicode versions are unsupported: identifier
canonicalization rejects them.

## Reporting a vulnerability

- Report suspected vulnerabilities **privately** to the project owner through the
  repository's private channel, such as GitHub Security Advisories where enabled. Do not open
  a public issue that contains exploit details.
- Never include a real master passphrase, raw keyfile contents, derived keys, vault plaintext,
  backup contents, or generated passwords in a report, log, screenshot, or test case.
  Reproduce with synthetic, clearly marked non-secret data.
- Include the affected commit or version, operating system, Python and Unicode versions, the
  steps to reproduce, and the impact observed.
- Do not test against systems or data you do not own or have permission to test.
- Do not attempt to exploit a vulnerability beyond the minimum needed to demonstrate it.

There is no bug bounty and no response-time guarantee. Reports are triaged against the
constitution, threat model, and approved specifications. If a report involves exposed secret
material, treat that as an incident: rotate the affected credentials and do not rewrite Git
history without explicit authorization.

## Security model

MasterKey is a local-first, offline application. It contains no telemetry, analytics, silent
update, cloud synchronization, or network call.

### Two-secret authentication

Passwords and vault keys derive from two independent secrets, both mandatory:

1. a master passphrase stored only as an opaque in-memory buffer, and
2. a 144-byte `MKEYFILE` v1 record containing 256 bits of random key material.

Neither secret alone is sufficient. Authentication checks the embedded verification tag in
constant time and returns a single generic authentication error, so a wrong passphrase and a
wrong keyfile cannot be distinguished.

### Cryptographic construction

- **Argon2id** (`argon2id-v1`) via `argon2-cffi` with version 19 and defaults `time_cost=3`,
  `memory_cost=65536` KiB, `parallelism=4`. Stored parameters are validated, never clamped:
  time 3–10, memory 65536–1048576 KiB in 1024 KiB steps, parallelism 1–8.
- **HKDF-SHA-256** subkeys with a per-context salt derived from the keyfile salt and a
  versioned label; the label is also the HKDF `info`. Distinct labels separate vault, backup,
  keyfile verification, keyfile integrity, and password-generation use.
- **HMAC-SHA-256** for keyfile tags; all tag comparisons use `hmac.compare_digest`.
- **AES-256-GCM** from `cryptography` for the vault and backups, with a fresh 12-byte random
  nonce, a 16-byte tag, and fixed-width associated data (91 bytes vault, 116 bytes backup)
  built from typed fields. Decryption returns plaintext only after tag authentication.
- No cryptographic primitive is implemented from scratch and no fallback algorithm is
  substituted when a library is unavailable; the operation fails closed instead.

### What MasterKey stores and does not store

- Generated passwords are transient and are never written to disk, logs, or diagnostics.
- The vault stores service profiles and preferences encrypted under a vault-specific key.
- Backups contain the vault content encrypted under an independent backup key.
- The passphrase, raw keyfile bytes, derived keys, and vault plaintext are never logged or
  placed in error messages.
- Partial-failure paths leave no usable credential behind and return no password.

### Local storage controls

- Data lives under the XDG base directories: vault and backups in
  `$XDG_DATA_HOME/masterkey/`, the rollback marker in `$XDG_STATE_HOME/masterkey/`, and UI
  preferences in `$XDG_CONFIG_HOME/masterkey/`.
- Vault, backup, and marker directories are created with mode `0700`; keyfile, vault, backup,
  lock, marker, and settings files are written with mode `0600`. The UI configuration
  directory uses the process default permissions and its settings file contains no secrets.
- Writes use a same-directory temporary file, file `fsync`, atomic rename, and directory
  `fsync`.
- A vault operation holds an exclusive, non-blocking `fcntl.flock` across the full
  read-modify-write cycle; a competing process receives a "vault in use" error.
- The previous vault (`.bak`) and pre-restore/pre-migration copies are retained and never
  removed automatically.
- Reads are size-bounded and temporary-file cleanup is restricted to documented names.

### Interface controls

- Sensitive interface fields are cleared when the application locks or exits.
- Clipboard copying is explicit, and automatic clearing defaults to 30 seconds. Clearing
  occurs only when the clipboard still contains the copied password.
- Idle locking defaults to 300 seconds; secret reveal defaults to 15 seconds.
- Preference ranges are validated; invalid values fall back to defaults rather than being
  applied unchecked.

## Explicit limitations

MasterKey does **not** claim, and must not be described as providing, protection against:

- a compromised operating system, firmware, hypervisor, or container runtime;
- malware, spyware, or a compromised Python runtime, dependency, or package index;
- keyloggers, input-method capture, screen capture, or clipboard monitors and managers;
- physical access, memory forensics, swap or hibernation inspection, or core dumps;
- an attacker who knows or guesses both secrets;
- weaknesses in third-party services where a generated password is used.

Additional documented boundaries:

- **Memory zeroization is best-effort.** The passphrase buffer is overwritten on close and on
  lock or keyfile replacement, but Python may retain copies, and swap, hibernation, core dumps,
  and crash reporters are outside the application's control.
- **Nonce-reuse protection is in-process only.** Encryption uses a fresh 96-bit CSPRNG nonce
  and an in-memory ledger, which is lost on restart. Security relies on nonce randomness and on
  not encrypting with the same key from multiple processes.
- **The rollback marker is unauthenticated.** It warns when a generation is older than the last
  accepted one for the same vault identity. A local attacker can alter or delete it. It is not
  rollback protection.
- **Clipboard clearing is best-effort.** A clipboard manager or monitor may already have
  captured the password, and clearing cannot retract it.
- **File deletion is not secure erasure.** SSDs, copy-on-write filesystems, snapshots, and
  backups may retain deleted vault, backup, or keyfile data.
- **No secret recovery exists.** Losing the passphrase or the keyfile, or both, makes the vault
  and backups unrecoverable.
- **Distribution artifacts are unsigned.** Python and Debian builds carry SHA-256 checksums,
  and the release workflow creates a draft release for owner review, but no signing key or
  verified build provenance is configured. Verify checksums and build from reviewed source.
- **Debian packages use distribution libraries.** `python3-argon2` and
  `python3-cryptography` may be older than the hash-pinned development versions, and the
  `.deb` install path is not covered by `--require-hashes`.

## Dependency and disclosure policy

- Virtual-environment runtime and development dependencies are hash-pinned; installs use
  `--require-hashes`. Debian packages use distribution-provided libraries as noted above.
- CI runs `pip-audit` against the runtime lock file and a `detect-secrets` baseline audit.
- Security-relevant failures block progress and release.
- Dependencies must be justified, minimal, maintained, and GPL-3.0 compatible.
- Security documentation is versioned with the project. Automated tests, convergence reports,
  and CI success do not replace independent review.
- Security claims must be scoped, evidence-based, and explicit about limitations. Unsupported
  claims are treated as documentation defects.

## License and warranty

MasterKey is licensed under the GNU General Public License, version 3 only. It is provided
without warranty, to the extent permitted by law, as stated in [LICENSE](LICENSE).
