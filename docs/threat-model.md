# MasterKey Threat Model

**Status**: Approved for Phase 2 and updated with Feature 001 implementation traceability.
This document evaluates threats; it does not authorize a commit, a release, or real-world
credential use.

**Version**: 0.1.2
**Created**: 2026-12-02
**Last updated**: 2026-12-03
**Owner**: MasterKey project owner
**Author**: OpenCode
**Review status**: Project-owner security review completed and approved 2026-12-03.
External independent review is recommended before release and is not recorded here.

## 1. Purpose and Scope

This threat model defines the assets MasterKey protects, the adversaries it considers, the
attacks it mitigates, and the risks it cannot remove. It is a prerequisite for cryptographic
implementation under the [constitution](../.specify/memory/constitution.md) and accompanies
the [cryptographic architecture](cryptographic-architecture.md).

It covers version 1.0 on Ubuntu 24.04 LTS and Debian-based systems, including setup,
verification, deterministic generation, keyfile handling, the encrypted vault, and backups.

It does not cover cloud services (none exist), multi-user server deployments, biometrics,
hardware security keys, or future network features.

### 1.1 Normative language

`MUST`, `MUST NOT`, `SHOULD`, and `MAY` are used as in RFC 2119.

### 1.2 Relationship to other documents

- The constitution defines non-negotiable security requirements.
- [PROJECT_SPEC.md](../PROJECT_SPEC.md) defines product scope.
- [Feature 001](../specs/001-two-secret-password-generation/spec.md) defines the initial
  two-secret, generation, and policy behavior.
- The [cryptographic architecture](cryptographic-architecture.md) defines the mechanisms
  referenced here.

## 2. System Description and Trust Boundaries

MasterKey is a local desktop application with a PySide6 interface and a cryptographic core
that does not depend on the GUI. Persistent state is limited to the keyfile, the encrypted
vault, and encrypted backups. Generated passwords and secrets are transient.

```
+-------------------+
|       User        |
+---------+---------+
          |
          v
+-------------------+        +------------------------+
| PySide6 interface |<------>| Clipboard / display /  |
| (sensitive fields)|        | input methods (OS)     |
+---------+---------+        +------------------------+
          |
          v
+-------------------+
| Cryptographic and |
| policy core       |
+---------+---------+
          |
          v
+-------------------+        +------------------------+
| Filesystem        |<------>| OS memory, swap, core  |
| keyfile, vault,   |        | dumps, crash reports   |
| backups           |        +------------------------+
+-------------------+
```

Trust boundaries:

1. **UI to core.** The UI is untrusted input for the core. The core validates everything and
   never imports GUI code.
2. **Application to filesystem.** Files may be read, replaced, deleted, or tampered with by
   other processes with the same user rights.
3. **Application to operating system.** Memory, swap, clipboard, display, input methods,
   and process inspection are controlled by the OS, not by MasterKey.
4. **Build and dependency boundary.** Libraries and packages are trusted only as far as their
   review, pinning, and verification allow.

## 3. Assets

| ID | Asset | Confidentiality | Integrity | Availability |
|---|---|---|---|---|
| A-01 | Master passphrase | Critical | Critical | Critical |
| A-02 | Keyfile and its 256-bit key material | Critical | Critical | Critical |
| A-03 | Derived keys (`K_pw`, `K_gen`, `K_vault`, `K_backup`, `K_verify`, `K_int`) | Critical | Critical | High |
| A-04 | Generated passwords | Critical | High | Moderate |
| A-05 | Vault plaintext: services, accounts, policies | High | Critical | High |
| A-06 | Vault ciphertext | Moderate | Critical | High |
| A-07 | Encrypted backups | Moderate | Critical | High |
| A-08 | Verification record (`verification_tag`) | Low | Critical | High |
| A-09 | Logs, diagnostics, crash reports | Critical (must contain no secrets) | High | Low |
| A-10 | Source code, build artifacts, releases | High | Critical | High |

The verification record is not secret. Its integrity matters because tampering can cause
denial of service or a misleading authentication result.

## 4. Security Objectives

1. **Two-secret confidentiality.** Neither the passphrase nor the keyfile alone may be
   sufficient to derive a password or decrypt the vault.
2. **Explicit authentication.** A wrong passphrase, wrong keyfile, damaged keyfile, or
   unsupported version is detected before any output is produced.
3. **Deterministic correctness.** Identical inputs and algorithm version produce identical
   passwords; changed inputs produce different passwords with overwhelming probability.
4. **Policy compliance.** Generated passwords satisfy length, category, exclusion, and
   minimum-count rules without modulo bias.
5. **Local operation.** No network transmission of secrets or profile data.
6. **Transient secrets.** The passphrase, raw key material, derived keys, and generated
   passwords are not persisted by MasterKey.
7. **Honest limitation disclosure.** Memory, clipboard, host compromise, and rollback risks
   are documented rather than hidden.
8. **Reproducibility.** Independent implementations can reproduce results from committed
   vectors.

## 5. Assumptions

If any assumption fails, the corresponding guarantees may fail.

1. The operating system, firmware, and hardware are not compromised.
2. One trusted user uses one operating-system account; no other user or process has
   legitimate access to that account.
3. Filesystem permissions are enforced, and keyfiles, vaults, and backups are stored with
   `0600` permissions in a `0700` directory.
4. The user keeps the keyfile separate from the vault and backups, so one theft does not
   yield both.
5. The user chooses a passphrase of 12–1024 Unicode code points and at most 4096 UTF-8
   bytes and does not reuse it for other services. MasterKey warns about weak choices but
   cannot measure real-world entropy.
6. The user obtains MasterKey and its dependencies from trusted sources and verifies
   signatures or checksums where provided.
7. The platform's cryptographically secure random source is sound.
8. The user is responsible for backups and for remembering the passphrase.
9. No network capability is present in the application; the OS may be online, but the
   application makes no outbound connections.

## 6. Adversaries

| ID | Adversary | Capabilities assumed |
|---|---|---|
| AD-1 | Opportunistic local thief | Reads or copies files, steals a laptop or backup, no code execution as the user |
| AD-2 | Offline attacker | Has a copied vault, backup, or keyfile, plus commodity hardware |
| AD-3 | Same-account malware | Runs code as the user; reads memory and files, injects input, observes the display and clipboard |
| AD-4 | Keylogger or input monitor | Captures keystrokes through software or hardware |
| AD-5 | Clipboard monitor | Reads or records clipboard contents, including clipboard managers |
| AD-6 | Compromised OS or hypervisor | Controls the kernel, memory, devices, and scheduling |
| AD-7 | Supply-chain attacker | Compromises a dependency, build tool, or distribution channel |
| AD-8 | Shoulder surfer or screen capturer | Observes the screen or a recording |
| AD-9 | Malicious insider with repository access | Alters source, tests, or artifacts, subject to review |
| AD-10 | Coercive attacker | Compels the user to reveal secrets or act |
| AD-11 | Physical attacker | Accesses the device, memory, or storage directly |
| AD-12 | Malicious keyfile or profile supplier | Provides a crafted keyfile, profile, or backup |

Adversaries AD-3 through AD-6, AD-10, and parts of AD-11 are outside the protection
boundary. They are analyzed so that the limitation is explicit, not implied.

## 7. Threat Scenarios

Risk is rated qualitatively. Likelihood and impact are combined into an overall rating of
Low, Medium, High, or Critical. "Residual" is the risk remaining after the stated
mitigations.

### 7.1 Summary

| ID | Threat | Rating | Status |
|---|---|---|---|
| T-01 | Theft of the encrypted vault | Medium | Mitigated by design |
| T-02 | Theft of the keyfile alone | High | Partially mitigated |
| T-03 | Theft of the passphrase alone | Low | Mitigated by design |
| T-04 | Offline brute force of the passphrase | High | Partially mitigated |
| T-05 | Accidental keyfile modification | Medium | Mitigated by design |
| T-06 | Malicious software on the host | Critical | Out of scope |
| T-07 | Keylogger | Critical | Out of scope |
| T-08 | Clipboard monitoring and clipboard managers | High | Partially mitigated |
| T-09 | Compromised operating system | Critical | Out of scope |
| T-10 | Backup theft | Medium | Mitigated by design |
| T-11 | Dependency compromise | High | Partially mitigated |
| T-12 | Malicious application update | High | Partially mitigated |
| T-13 | Shoulder surfing and screen capture | High | Partially mitigated |
| T-14 | Memory scraping, swap, hibernation, core dumps | High | Partially mitigated |
| T-15 | Vault rollback, replacement, or deletion | High | Partially mitigated |
| T-16 | Keyfile tampering or substitution | High | Partially mitigated |
| T-17 | Identifier collision and confusables | Medium | Documented trade-off |
| T-18 | Randomness source failure | Critical | Partially mitigated |
| T-19 | AES-GCM nonce reuse | Critical | Mitigated by design |
| T-20 | Weak passphrase or weak policy | High | Partially mitigated |
| T-21 | Secret leakage through logs and diagnostics | High | Partially mitigated |
| T-22 | Theft of an unlocked device | High | Partially mitigated |
| T-23 | Coercion or duress | Critical | Out of scope |
| T-24 | Loss of keyfile or passphrase | High | Documented limitation |
| T-25 | Malicious or malformed profile import | Medium | Partially mitigated |
| T-26 | Timing and side-channel leakage | Medium | Partially mitigated |
| T-27 | KDF parameter abuse (denial of service) | Medium | Mitigated by design |
| T-28 | Data remanence after deletion | High | Out of scope for assurance |
| T-29 | Keyfile substitution or social engineering | High | Partially mitigated |
| T-30 | Malicious source, test, or build change | High | Partially mitigated |

### 7.2 T-01 Theft of the Encrypted Vault

**Scenario.** An attacker obtains `vault.json` or an equivalent vault file but not the
keyfile or passphrase.

**Impact.** Disclosure of service names, account identifiers, and policies if
confidentiality fails; modification or deletion of profile data.

**Mitigations.**

- AES-256-GCM with `K_vault` derived from `K_pw || K_kf`.
- The keyfile's 256-bit key material is unknown to the attacker, so the passphrase cannot be
  tested against the vault without it.
- Nonce uniqueness and tag verification before parsing.
- `0600` file permissions and a `0700` directory.
- No plaintext cache of vault contents.

**Residual risk.** Metadata such as file size, timestamps, and existence may leak. If the
keyfile is also stolen, see T-02 and T-04. Authenticated encryption does not prevent
deletion, rollback, or replacement (T-15).

**Status.** Mitigated by design; independent implementation review required.

### 7.3 T-02 Theft of the Keyfile Alone

**Scenario.** An attacker obtains the keyfile but not the passphrase or vault.

**Impact.** The attacker can attempt offline passphrase guessing against the embedded
verification record. Success yields `K_pw`, then all derived keys for that keyfile, and
therefore every password for every profile, even without the vault if service, account, and
policy are known or guessed.

**Mitigations.**

- The 256-bit key material alone is not a password-generation key.
- Verification requires Argon2id with calibrated memory and time cost.
- The passphrase must be 12–1024 Unicode code points and at most 4096 UTF-8 bytes; weak
  choices trigger a warning.
- The passphrase is never stored, so it cannot be read from the keyfile.
- Verification failures are generic and do not reveal proximity to success.

**Residual risk.** The verification tag is, by construction, an offline passphrase-checking
oracle. An attacker with the keyfile can test guesses at the Argon2 cost with no rate limit.
A weak or reused passphrase may be recovered. MasterKey cannot detect that the keyfile was
copied. See Section 8.

**Status.** Partially mitigated. This is an explicit trade-off of standalone verification.

### 7.4 T-03 Theft of the Passphrase Alone

**Scenario.** An attacker learns or steals the passphrase but not the keyfile.

**Impact.** None against MasterKey if the keyfile remains secret, because derivation also
requires 256 bits of independent key material.

**Mitigations.**

- The keyfile is mandatory for every derivation.
- The passphrase alone cannot decrypt the vault or verify.
- No single-secret fallback exists.

**Residual risk.** If the attacker also obtains the keyfile, see T-02 and T-04. Passphrase
reuse on other services is outside MasterKey's control. Phishing or coercion is T-23.

**Status.** Mitigated by design.

### 7.5 T-04 Offline Brute Force of the Passphrase

**Scenario.** An attacker possesses the keyfile, or both the keyfile and the vault, and
guesses passphrases offline.

**Impact.** Recovery of the passphrase, then all derived keys and passwords.

**Mitigations.**

- Argon2id with a calibrated memory cost of at least 64 MiB, time cost of at least 3, and
  4 lanes by default.
- Per-keyfile random 16-byte salt, with per-context HKDF salts derived from it, preventing
  precomputation across keyfiles and contexts.
- 12-character minimum and weak-passphrase warnings.
- Parameters stored per keyfile, validated, and never silently downgraded.

**Residual risk.** Argon2id increases cost; it does not make a weak passphrase strong.
Human-chosen passphrases often have far less entropy than their length suggests. A
well-funded attacker with specialized hardware may succeed against weak or reused
passphrases. No quantitative resistance is claimed. The project MUST NOT describe 12
characters as "strong" without qualification.

**Status.** Partially mitigated.

### 7.6 T-05 Accidental Keyfile Modification

**Scenario.** A copy error, filesystem corruption, partial write, or truncation changes the
keyfile.

**Impact.** Authentication failure, inability to generate passwords, or generation of
unexpected passwords if corruption went undetected.

**Mitigations.**

- Fixed-size parsing with magic, format version, flags, KDF identifier, and parameter range
  checks.
- HMAC-SHA-256 integrity tag over the keyfile contents.
- Verification tag over the header, salt, and key material.
- Fail closed; no password is produced on any failure.
- Atomic writes and post-write verification.
- User-managed backups and backup verification.

**Residual risk.** A malicious attacker who rewrites the keyfile can recompute the
integrity tag because its key is derived from material in the file. The verification tag
still prevents forging acceptance without the passphrase, but denial of service remains
possible (T-16).

**Status.** Mitigated for accidental corruption.

### 7.7 T-06 Malicious Software on the Host

**Scenario.** Malware runs as the user or with higher privileges.

**Impact.** Theft of the passphrase, keyfile, derived keys, and generated passwords;
modification of the application; clipboard and screen capture; full compromise.

**Mitigations.** None are sufficient. MasterKey minimizes plaintext lifetime and avoids
persistence, which may reduce the window but does not prevent a same-account attacker.

**Residual risk.** Critical and outside the protection boundary. MasterKey MUST NOT claim
protection against malware.

**Status.** Out of scope by constitution.

### 7.8 T-07 Keylogger

**Scenario.** Software or hardware records keystrokes, including the master passphrase.

**Impact.** The attacker obtains one secret; combined with keyfile theft, full compromise.

**Mitigations.** None reliable. On-screen keyboards do not defeat screen capture, input
method inspection, or memory scraping and are not a claimed defense.

**Residual risk.** Critical and outside the protection boundary.

**Status.** Out of scope by constitution.

### 7.9 T-08 Clipboard Monitoring and Clipboard Managers

**Scenario.** Another application, a clipboard manager, a display server component, or an
accessibility tool reads the clipboard after the user copies a generated password.

**Impact.** Disclosure of a generated password for the affected service.

**Mitigations.**

- Copying is explicit; passwords are not copied automatically.
- Configurable auto-clear with a recommended default of 30 seconds.
- Clear only if the clipboard still contains the copied password, so unrelated clipboard
  content is not destroyed.
- Clear the clipboard on session lock if it still matches.
- Avoid placing other secrets on the clipboard.

**Residual risk.** Clipboard managers and other processes may capture the value before it is
cleared. Clearing is not guaranteed on all display servers, and a race is possible. The
clipboard is outside MasterKey's control. MasterKey MUST NOT claim that copied passwords are
protected.

**Status.** Partially mitigated; prevention is out of scope.

### 7.10 T-09 Compromised Operating System

**Scenario.** The kernel, hypervisor, firmware, or an administrator-level attacker controls
memory, devices, and scheduling.

**Impact.** Complete compromise of all secrets and outputs.

**Mitigations.** None. This is explicitly outside the protection boundary.

**Residual risk.** Critical.

**Status.** Out of scope by constitution.

### 7.11 T-10 Backup Theft

**Scenario.** An attacker obtains an encrypted backup file.

**Impact.** The same confidentiality risk as vault theft, plus exposure of older profiles and
policies if the backup is decrypted.

**Mitigations.**

- Backups use a distinct `K_backup` and AES-256-GCM.
- No key material or passphrase is stored in the backup.
- Restore requires the passphrase, the original keyfile, and a compatible version.
- `0600` permissions.

**Residual risk.** Metadata leakage; rollback and replacement (T-15); if the keyfile is also
stolen, offline guessing (T-04). Backups may contain obsolete policies that generate
outdated passwords.

**Status.** Mitigated by design, subject to the same limitations as the vault.

### 7.12 T-11 Dependency Compromise

**Scenario.** A cryptographic library, parser, packaging tool, or transitive dependency is
compromised or contains a vulnerability.

**Impact.** Disclosure or corruption of secrets, code execution, or build tampering.

**Mitigations.**

- Minimal dependency set, justified and version-constrained.
- Lock file with hashes where supported.
- Dependency vulnerability scanning in CI.
- Review of new dependencies and updates.
- No dynamic loading of untrusted plugins.
- Established libraries only; no custom cryptography.

**Residual risk.** Zero-day vulnerabilities, maintainer compromise, and build-environment
compromise remain possible. The project cannot audit every transitive dependency
continuously.

**Status.** Partially mitigated.

### 7.13 T-12 Malicious Application Update

**Scenario.** A user installs a tampered package or an attacker distributes a malicious
build.

**Impact.** Complete compromise.

**Mitigations.**

- No automatic or silent updates.
- User-initiated installation from a documented source.
- Signed releases and checksums where provided.
- Reproducible builds as a future goal.
- Public source and build instructions.

**Residual risk.** Users may install unverified packages; signing keys may be compromised;
reproducibility is not yet available.

**Status.** Partially mitigated.

### 7.14 T-13 Shoulder Surfing and Screen Capture

**Scenario.** A person or recorder observes the screen when a password is revealed.

**Impact.** Disclosure of one or more generated passwords.

**Mitigations.**

- Passwords are hidden by default and revealed only on explicit request.
- Auto-hide and session lock reduce exposure time.
- Clipboard use is explicit.

**Residual risk.** Screen capture, accessibility APIs, and direct observation are outside
the application's control.

**Status.** Partially mitigated; capture is out of scope.

### 7.15 T-14 Memory Scraping, Swap, Hibernation, and Core Dumps

**Scenario.** Secrets reside in process memory and are exposed through swap, hibernation
images, core dumps, crash reports, debuggers, `ptrace`, or `/proc/<pid>/mem`.

**Impact.** Disclosure of the passphrase, derived keys, or generated passwords.

**Mitigations.**

- Minimize the number and lifetime of secret copies.
- Use `bytearray` for derived keys and overwrite it when no longer needed.
- Avoid formatting secrets into strings and logs.
- Clear sensitive interface fields on lock.
- Recommend disabling core dumps for the application process and document how.
- Document swap and hibernation risk; recommend full-disk encryption.

**Residual risk.** Python's immutable `str` and `bytes`, garbage collection, interpreter
arenas, and library-internal copies prevent guaranteed erasure. MasterKey MUST NOT claim
secure memory wiping. A same-user or privileged attacker can read memory.

**Status.** Partially mitigated; no guarantee.

### 7.16 T-15 Vault Rollback, Replacement, or Deletion

**Scenario.** An attacker with filesystem access replaces the vault with an older valid
version, deletes it, or restores an old backup.

**Impact.** Generation of outdated or weaker passwords; loss of newer profiles; denial of
service.

**Mitigations.**

- Atomic writes and a recoverable previous state.
- A local last-seen version marker MAY warn about apparent rollback.
- Backups and user-visible version metadata.

**Residual risk.** AES-256-GCM authenticates content but not freshness. An attacker who
controls the filesystem can roll back or delete files, and can also roll back the local
marker. Rollback detection is best effort, not a security guarantee. Deletion is a
denial-of-service risk.

**Status.** Partially mitigated; rollback prevention is out of scope.

### 7.17 T-16 Keyfile Tampering or Substitution

**Scenario.** An attacker modifies keyfile bytes, swaps in a different valid keyfile, or
supplies a keyfile that they created.

**Impact.** Denial of service, misleading authentication errors, or, in a substitution
attack, tricking the user into using an attacker-known keyfile and passphrase.

**Mitigations.**

- Structural validation and integrity tag for accidental and unsophisticated modification.
- Verification tag binds the passphrase to the header, salt, and key material; an attacker
  without the passphrase cannot forge acceptance.
- Generic authentication errors.
- Users can compare a displayed keyfile fingerprint out of band in high-risk settings.
- Documentation warns against accepting keyfiles from untrusted parties.

**Residual risk.** An attacker with the keyfile can recompute the integrity tag and cause
denial of service. An attacker can create a new keyfile with a known passphrase and attempt
social engineering; if the user adopts both, the attacker knows both secrets. Keyfile
provenance is a user responsibility.

**Status.** Partially mitigated.

### 7.18 T-17 Identifier Collision and Confusables

**Scenario.** Two different service or account identifiers canonicalize to the same bytes,
or visually similar identifiers are confused.

**Impact.** The same password is generated for two accounts, or a password is generated for
the wrong account.

**Mitigations.**

- Deterministic, documented `idnorm-v1` rules.
- Canonicalization test vectors covering case folding, NFKC, and Unicode edge cases.
- Users can distinguish services by choosing distinct service names.
- Profile review shows the service and account used.

**Residual risk.** Case folding merges `ß` with `ss`; NFKC merges compatibility characters;
Turkish dotted and dotless `i` behave unexpectedly under case folding. Homoglyphs are not
detected in v1. These are accepted trade-offs of case-insensitive identifiers. A future
exact-identifier mode would require an algorithm-version change.

**Status.** Documented design trade-off; owner acceptance pending.

### 7.19 T-18 Randomness Source Failure

**Scenario.** The platform CSPRNG fails, is compromised, or returns predictable values
during keyfile or nonce generation.

**Impact.** Weak key material or nonce reuse, leading to full compromise.

**Mitigations.**

- Use `secrets` / `os.urandom` only, with no fallback to a non-cryptographic PRNG.
- Fail closed on exceptions.
- Verify keyfile length and structure after generation.
- Unique nonces per encryption.

**Residual risk.** A compromised OS random source is undetectable by the application and is
outside the protection boundary.

**Status.** Partially mitigated.

### 7.20 T-19 AES-GCM Nonce Reuse

**Scenario.** The same nonce is used twice under the same vault or backup key.

**Impact.** Catastrophic loss of confidentiality and integrity for affected ciphertexts.

**Mitigations.**

- Independent random 12-byte nonce per encryption.
- No nonce reuse across keys, profiles, backups, or retries.
- Bounded encryption count per key.
- Fail closed if the nonce source fails.
- Tests and review of nonce handling.

**Residual risk.** A random 96-bit nonce has negligible collision probability within the
bound, but an implementation defect or RNG failure could still cause reuse. Independent
review is required.

**Status.** Mitigated by design; implementation risk remains.

### 7.21 T-20 Weak Passphrase or Weak Policy

**Scenario.** The user chooses a short, common, or low-entropy passphrase, or a policy with
few allowed characters, short length, or many exclusions.

**Impact.** Easier offline guessing or weaker generated passwords.

**Mitigations.**

- 12-character minimum and weak-passphrase warning.
- Default policy length of 16 and a minimum of 8.
- Exclusions and minimum counts validated; impossible policies rejected.
- Approximate entropy estimate with a warning below 60 bits.
- Documentation explains trade-offs.

**Residual risk.** Warnings are advisory. Users may accept weak choices. MasterKey cannot
measure real-world passphrase entropy or prevent reuse.

**Status.** Partially mitigated.

### 7.22 T-21 Secret Leakage through Logs and Diagnostics

**Scenario.** A bug, debug statement, exception, crash reporter, or third-party library
writes a secret to a log, terminal, file, or diagnostic report.

**Impact.** Disclosure of the passphrase, keys, or generated passwords.

**Mitigations.**

- Structured logging with explicit redaction.
- Dedicated secret types and no interpolation into general strings.
- No secret values in exception messages.
- Tests that scan logs and captured output for canaries.
- Production builds without debug output.

**Residual risk.** Third-party libraries and crash reporters may capture memory or inputs.
Python tracebacks can include local variable representations if not carefully handled.

**Status.** Partially mitigated.

### 7.23 T-22 Theft of an Unlocked Device

**Scenario.** An attacker takes a device while the application is unlocked.

**Impact.** Access to an active session and generated passwords.

**Mitigations.**

- Configurable idle-timeout lock.
- Clearing sensitive fields and derived keys on lock.
- Explicit password reveal and clipboard clearing.

**Residual risk.** A locked screen does not protect against an attacker who can access memory
or the OS. Physical access is outside the protection boundary.

**Status.** Partially mitigated.

### 7.24 T-23 Coercion or Duress

**Scenario.** An attacker compels the user to reveal the passphrase or generate a password.

**Impact.** Disclosure of secrets.

**Mitigations.** None in version 1.0. No duress mode or plausible-deniability feature is
planned.

**Residual risk.** Critical and outside the technical protection boundary.

**Status.** Out of scope.

### 7.25 T-24 Loss of Keyfile or Passphrase

**Scenario.** The user loses the keyfile or forgets the passphrase, or a backup is
incomplete.

**Impact.** Permanent loss of access to profiles and ability to regenerate passwords.

**Mitigations.**

- Clear documentation of the two-secret requirement.
- Keyfile backup verification and encrypted vault backups.
- Export and migration support.

**Residual risk.** There is no recovery without both secrets. MasterKey MUST NOT claim
otherwise. Backups may themselves be lost or damaged.

**Status.** Documented limitation; owner acceptance pending.

### 7.26 T-25 Malicious or Malformed Profile Import

**Scenario.** A crafted profile or import file contains invalid bounds, unexpected fields, or
content designed to exhaust resources or cause misgeneration.

**Impact.** Denial of service, incorrect passwords, or policy bypass.

**Mitigations.**

- Strict schema validation with bounds and types.
- Rejection of unknown or incompatible versions.
- No code execution from profiles or imports.
- Policy revalidation before generation.
- Confirmation for derivation-relevant changes.

**Residual risk.** Parser bugs and resource exhaustion remain possible. Profile sharing is
limited in version 1.0.

**Status.** Partially mitigated.

### 7.27 T-26 Timing and Side-Channel Leakage

**Scenario.** An attacker measures timing, cache behavior, power, or electromagnetic
emissions to learn secrets.

**Impact.** Potential key or passphrase disclosure.

**Mitigations.**

- Constant-time tag comparison.
- Argon2id library implementation.
- No secret-dependent error messages.
- Rejection sampling loops depend on the pseudorandom stream, which is already reflected in
  output; no additional secret-dependent branch is claimed.

**Residual risk.** Shared-hardware cache attacks, power analysis, and electromagnetic
analysis are outside the protection boundary. Python's runtime is not constant-time.

**Status.** Partially mitigated; advanced side channels out of scope.

### 7.28 T-27 KDF Parameter Abuse

**Scenario.** A malicious keyfile specifies an enormous memory or time cost, causing
exhaustion or a very long stall.

**Impact.** Denial of service.

**Mitigations.**

- Strict allowed ranges for `time_cost`, `memory_cost`, and `parallelism`.
- Rejection of out-of-range or malformed values before allocation.
- No clamping or silent substitution.

**Residual risk.** The maximum allowed cost (1 GiB, 10 iterations, 8 lanes) can still be
expensive. A malicious but in-range keyfile can cause a noticeable delay.

**Status.** Mitigated by design within the chosen bounds.

### 7.29 T-28 Data Remanence after Deletion

**Scenario.** Deleted keyfiles, vaults, backups, logs, or temporary files remain recoverable
from storage, snapshots, journals, or backups.

**Impact.** Disclosure of secrets or profiles after the user believes they are gone.

**Mitigations.**

- Restrictive permissions.
- Atomic writes that avoid partial plaintext.
- No plaintext temporary files.
- Documentation of deletion limits.

**Residual risk.** SSD wear leveling, filesystem journaling, snapshots, and external backups
can retain data. MasterKey does not implement secure deletion and MUST NOT claim it.

**Status.** Out of scope for assurance; documented.

### 7.30 T-29 Keyfile Substitution or Social Engineering

**Scenario.** An attacker persuades the user to use a keyfile the attacker created, often
together with a passphrase the attacker knows or can guess.

**Impact.** Full compromise of any password generated with that keyfile.

**Mitigations.**

- Display a keyfile fingerprint for out-of-band comparison.
- Document that keyfiles must come only from the user's own setup.
- Warn against restoring keyfiles from untrusted sources.
- Require explicit confirmation when selecting an unfamiliar keyfile.

**Residual risk.** A convinced user can defeat any technical control. Social engineering is
outside the technical boundary.

**Status.** Partially mitigated; user education required.

### 7.31 T-30 Malicious Source, Test, or Build Change

**Scenario.** A contributor, compromised account, or build-pipeline attacker alters
application code, tests, test vectors, or packaging to weaken security or hide behavior.

**Impact.** A backdoor, a false sense of correctness, altered derivation, or a compromised
release.

**Mitigations.**

- Code review of all changes before merge.
- Protected main branch and CI gates for tests, linting, type checks, and security scans.
- Independent generation and second-person review of test vectors.
- Pinned dependencies, lock files, and vulnerability scanning.
- Signed releases and checksums where provided.
- Reproducible builds as a future goal.
- Independent source-code security review before real-world use is recommended.

**Residual risk.** Reviewer collusion, account compromise, and build-environment compromise
remain possible. Repository history can be rewritten by an authorized attacker. The project
cannot prove that a distributed binary matches the reviewed source until reproducible builds
are available.

**Status.** Partially mitigated.

## 8. Verification Record Oracle Analysis

The embedded verification record is required by Feature 001 but changes the threat picture
for keyfile-only theft.

Construction:

```
L_verify = "MasterKey/v1/keyfile-verification"
L_tag = "MasterKey/v1/keyfile-verification-tag"
salt_ctx = SHA-256("MasterKey/v1/hkdf-salt" || salt || L_verify)
K_verify = HKDF-SHA-256(K_pw || K_kf, salt_ctx, L_verify)
verification_tag = HMAC-SHA-256(K_verify, L_tag || header || salt || key_material)
```

An attacker who possesses the keyfile knows `K_kf`, `salt`, the derived `salt_ctx`, and the
KDF parameters. For each candidate passphrase they can compute `K_pw`, derive `K_verify`,
and test the tag. The cost per guess is one Argon2id derivation plus one HKDF and one HMAC.

Implications:

1. **New oracle.** Before this decision, a keyfile alone did not permit passphrase testing
   unless the vault was also present. The verification record makes keyfile-only theft
   sufficient for offline guessing.
2. **No new secret exposure.** The tag does not reveal the passphrase or `K_pw`; it only
   permits guesses.
3. **Same class as vault-based verification.** An attacker with both keyfile and vault could
   already test guesses against the vault tag. The embedded record broadens the attacker set
   to keyfile-only theft.
4. **Defense is cost.** Argon2id calibrated to 0.5-1.0 seconds per derivation on the
   reference platform, with at least 64 MiB of memory, is the primary defense.
5. **No rate limiting.** Offline guessing cannot be rate-limited by MasterKey.
6. **Mitigation options for the future.** Higher Argon2 cost, stronger passphrase guidance,
   or an optional detached verification record. Any change requires a format and algorithm
   version decision.

The project MUST NOT describe standalone verification as risk-free. It is an explicit
usability, portability, and security trade-off.

## 9. What MasterKey Protects Against

Subject to the assumptions in Section 5 and the residual risks above, MasterKey is designed
to:

- Prevent derivation of passwords from the passphrase alone.
- Prevent derivation of passwords from the keyfile alone.
- Prevent decryption of a stolen vault or backup without both secrets.
- Detect wrong passphrases, wrong keyfiles, damaged keyfiles, and unsupported versions
  before generating output.
- Detect accidental keyfile corruption.
- Keep profiles confidential at rest under the two-secret model.
- Generate deterministic, policy-compliant, unbiased passwords.
- Avoid network transmission of secrets and profile data.
- Avoid persisting the passphrase, raw key material, and generated passwords.
- Warn about weak passphrases and weak policies.
- Clear the clipboard on a best-effort basis when configured.

## 10. What MasterKey Does Not Protect Against

MasterKey does not and must not claim to protect against:

- A compromised operating system, kernel, hypervisor, firmware, or hardware.
- Malware, spyware, or malicious processes running as the user.
- Keyloggers, input-method inspection, or accessibility-based capture.
- Clipboard managers or other applications that read the clipboard.
- Screen capture, screen recording, or shoulder surfing.
- Memory scraping, swap, hibernation images, core dumps, crash reports, debuggers, or
  same-user process inspection.
- An attacker who obtains both the keyfile and the passphrase.
- Offline guessing of a weak or reused passphrase when the keyfile is also stolen.
- Rollback, deletion, or replacement of the vault or backups by a filesystem-level attacker.
- Loss of the keyfile or passphrase.
- Coercion, duress, or social engineering.
- Physical attacks such as cold-boot, DMA, or direct memory access.
- Advanced side channels such as power, electromagnetic, or shared-cache analysis.
- Secure deletion or data remanence on modern storage.
- Supply-chain compromise of dependencies, build tools, or distribution channels.
- Malicious application updates installed by the user.

## 11. Residual Risk Register

These risks require explicit project-owner acceptance before implementation and again before
any recommendation for real-world credentials.

| ID | Residual risk | Severity | Acceptance |
|---|---|---|---|
| R-01 | Keyfile-only theft enables offline passphrase guessing | High | Pending |
| R-02 | Weak or reused passphrase may be cracked offline | High | Pending |
| R-03 | Host compromise defeats all protections | Critical | Pending (out of scope) |
| R-04 | Clipboard managers and monitors can capture passwords | High | Pending |
| R-05 | Python memory, swap, and core dumps can expose secrets | High | Pending |
| R-06 | Vault rollback and deletion are not preventable | High | Pending |
| R-07 | Identifier canonicalization can merge distinct accounts | Medium | Pending |
| R-08 | Keyfile substitution relies on user vigilance | High | Pending |
| R-09 | Supply-chain and update compromise remain possible | High | Pending |
| R-10 | No recovery without both secrets | High | Pending |
| R-11 | Data may persist after deletion | High | Pending |
| R-12 | Advanced side channels are out of scope | Medium | Pending |
| R-13 | Coercion and physical attacks are out of scope | Critical | Pending (out of scope) |
| R-14 | Source, test, or build-pipeline compromise remains possible | High | Pending |

No residual risk is formally accepted by this draft. Acceptance requires a recorded
project-owner decision.

## 12. Required Threat Coverage

The constitution requires the threat model to evaluate at least the following. Each is
mapped to a scenario above.

| Required threat | Scenario |
|---|---|
| Theft of the encrypted vault | T-01 |
| Theft of the keyfile alone | T-02 |
| Theft of the passphrase alone | T-03 |
| Offline brute-force attacks | T-04 |
| Accidental keyfile modification | T-05 |
| Malicious software | T-06 |
| Keyloggers | T-07 |
| Clipboard monitoring | T-08 |
| Compromised operating systems | T-09 |
| Backup theft | T-10 |
| Dependency compromise | T-11 |
| Malicious application updates | T-12 |

Additional coverage beyond the minimum: T-13 through T-30.

## 13. Requirements Traceability

| Requirement | Threat coverage |
|---|---|
| FR-001 two secrets, passphrase minimum | T-02, T-03, T-04, T-20 |
| FR-002 256-bit keyfile randomness | T-03, T-18 |
| FR-003 versioned keyfile with verification record | T-05, T-16 |
| FR-004 keyfile validation | T-05, T-16, T-27 |
| FR-005 reject invalid keyfiles | T-05, T-16, T-27 |
| FR-006 filename and location independence | T-16 |
| FR-008 no secret persistence | T-14, T-21, T-28 |
| FR-009 no passphrase in logs | T-21 |
| FR-010 standalone verification | T-02, T-16, Section 8 |
| FR-011 detect wrong, corrupted, unsupported | T-05, T-16 |
| FR-012 generic authentication failure | T-02, T-26 |
| FR-013 fail closed | T-05, T-16 |
| FR-016 deterministic output | T-17 |
| FR-018 identifier normalization | T-17 |
| FR-023 explicit reveal | T-13 |
| FR-024 transient passwords | T-14, T-21, T-28 |
| FR-029 policy rejection | T-20, T-25 |
| FR-031 no modulo bias | T-20 |
| FR-034 local operation | T-11, T-12 |
| FR-035 no network transmission | T-06, T-09 |

## 13.1 Feature 001 Implementation Traceability

This subsection records where the Feature 001 core implements, tests, or explicitly leaves
open each threat-relevant control. It is a traceability record, not a security approval.
File paths are relative to the repository root.

| Threat / control | Implementation | Evidence | Residual status |
|---|---|---|---|
| T-02, T-04 Argon2id passphrase hardening | `src/masterkey/crypto/kdf.py` | `tests/unit/test_crypto_kdf.py`; `keyfile-001` vector | Partially mitigated; no quantitative resistance claimed |
| T-03, T-18 two-secret key material | `src/masterkey/keyfile/service.py`, `src/masterkey/secrets.py` | `tests/integration/test_setup_and_generate.py`, `test_secret_canaries.py` | Mitigated by design; host compromise out of scope |
| T-05, T-16 keyfile structure and tags | `src/masterkey/keyfile/format.py` | `tests/unit/test_keyfile_format.py`; `keyfile-001`, `negative-*` vectors | Accidental corruption mitigated; forged keyfile remains possible |
| T-08, T-13 clipboard and reveal | Desktop-interface feature | Not implemented by Feature 001 | Deferred; no protection claimed |
| T-11, T-12, T-30 dependencies and build | `pyproject.toml`, `.github/workflows/ci.yml`, `.secrets.baseline` | CI gates; lock files blocked (T003) | Partially mitigated; lock files pending |
| T-14, T-28 memory and remanence | `src/masterkey/secrets.py` (`close()` best effort) | `tests/unit/test_secrets.py` | No erasure guarantee; documented |
| T-17 identifier collision | `src/masterkey/identity/canonicalize.py` | `canonicalization-*` vectors; Unicode 15 gate | Accepted trade-off; homoglyphs not detected |
| T-20 weak passphrase and policy | `src/masterkey/secrets.py`, `src/masterkey/policy/` | `tests/unit/test_secrets.py`, `test_policy_validation.py`, `tests/integration/test_policy_matrix.py` | Advisory warnings only |
| T-21 secret leakage | `src/masterkey/errors.py`, redacted `repr()` implementations | `tests/integration/test_secret_canaries.py` | Partially mitigated; Python runtime copies remain |
| T-25 malformed policy or profile input | `src/masterkey/policy/validation.py`, `src/masterkey/profiles/` | `policy-reject-*` vectors; `test_profiles_versioning.py` | Partially mitigated; parser bugs remain possible |
| T-26 timing and side channels | `src/masterkey/crypto/hmac.py`, `src/masterkey/generation/stream.py` | `tests/unit/test_crypto_hmac.py`; `test_bias.py` | Constant-time tag comparison only; Python is not constant-time |
| T-27 KDF parameter abuse | `src/masterkey/crypto/kdf.py`, `src/masterkey/keyfile/format.py` | `test_crypto_kdf.py`, `test_keyfile_format.py` | Bounded, but maximum in-range cost can still stall |
| FR-034, FR-035 local operation | Core package contains no network imports | `tests/integration/test_offline.py`, `tests/unit/test_public_api.py` | Mitigated by design and test |
| SC-011 no modulo bias | `src/masterkey/generation/stream.py` | `tests/integration/test_bias.py`, `statistics.json` | Gate must run on the approved runtime |

Explicit non-claims for Feature 001:

- MasterKey does **not** protect against a compromised operating system, kernel, hypervisor,
  firmware, or hardware.
- MasterKey does **not** protect against malware, spyware, or malicious processes running as
  the user.
- MasterKey does **not** protect against keyloggers, input-method inspection, accessibility
  capture, screen capture, or shoulder surfing.
- MasterKey does **not** protect against clipboard managers or any process that reads the
  clipboard.
- MasterKey does **not** claim guaranteed memory erasure; Python `str`/`bytes` copies, swap,
  hibernation, core dumps, and crash reports remain outside its control.
- MasterKey does **not** claim that a 12-code-point passphrase is strong, nor that Argon2id
  makes a weak or reused passphrase safe.
- MasterKey does **not** prevent vault or backup rollback, replacement, or deletion, and it
  does **not** implement secure deletion.
- MasterKey does **not** provide recovery without both secrets, and it does **not** defend
  against coercion, duress, social engineering, or physical attacks.

Residual risks R-01 through R-14 remain open. Feature 001 implementation does not accept any
residual risk on the project owner's behalf, and it does not replace independent
cryptographic and source-code review.

## 13.2 Feature 002 Implementation Traceability

This subsection records where Feature 002 implements, tests, or explicitly leaves open each
vault, profile, backup, restore, recovery, and migration control. It is a traceability record,
not a security approval. File paths are relative to the repository root. The per-task history
is in `PROJECT_PROGRESS.md`; this matrix is the validated summary.

| Threat / control | Implementation | Evidence | Residual status |
|---|---|---|---|
| T-01 theft of the encrypted vault | `src/masterkey/vault/crypto.py`, `service.py`, `envelope.py` | `tests/unit/test_vault_crypto.py`, `test_vault_envelope.py`; `tests/integration/test_vault_lifecycle.py`; `vault/v1/aead-001`, `envelope-001`, `tamper-001`, `swap-001` | Mitigated under the two-secret model; host compromise out of scope |
| T-10 theft of an encrypted backup | `src/masterkey/backup/service.py`, `envelope.py` | `tests/unit/test_backup_service.py`; `tests/integration/test_backup_create_verify.py`; `backup/v1/aead-001`, `envelope-001`, `tamper-001`, `swap-001` | Mitigated under the two-secret model; backup copies are not deletion-protected |
| T-15 rollback, replacement, or deletion | `src/masterkey/vault/marker.py`, `storage.py`, `service.py` | `tests/unit/test_vault_marker.py`; `tests/integration/test_vault_recovery.py`; `vault/v1/marker-001` | **Not** rollback protection; best-effort warning only |
| T-16 keyfile tampering or substitution | `src/masterkey/vault/envelope.py`, `service.py`; keyfile identity and KDF binding in the vault AAD | `tests/integration/test_vault_lifecycle.py`; `tests/unit/test_vault_envelope.py` | Different keyfile fails closed; forged keyfile with valid two secrets remains possible |
| T-18 randomness source failure | `src/masterkey/vault/crypto.py` raises `NonceError`; callers abort before writing | `tests/integration/test_vault_fault_injection.py` | Mitigated for the tested failure path; OS CSPRNG trust remains an assumption |
| T-19 AES-GCM nonce reuse | Fresh random 12-byte nonce per encryption; in-process ledger refuses a detected repeat | `tests/unit/test_vault_crypto.py`; `tests/integration/test_vault_fault_injection.py` | Mitigated in-process; not a global guarantee across processes or hosts |
| T-21 secret leakage through logs and diagnostics | Redacted representations; generic authentication errors; no secret persistence | `tests/integration/test_vault_secret_canaries.py`; `tests/integration/test_vault_offline.py` | Partially mitigated; Python runtime copies and crash reporters remain |
| T-25 malformed profile or content input | Strict JSON, bounded lengths, schema validation in `vault/json_strict.py`, `content.py`, `profile_store.py` | `tests/unit/test_vault_json_strict.py`, `test_vault_content.py`, `test_vault_profile_store.py`; `vault/v1/content-001` | Malformed input rejected; parser defects remain possible |
| T-27 KDF parameter abuse | KDF parameters bound into the vault AAD and checked against the keyfile | `tests/unit/test_vault_envelope.py`; `tests/integration/test_vault_lifecycle.py`, `test_vault_recovery.py` | In-place KDF changes are refused; maximum in-range cost can still stall |
| T-28 data remanence after deletion | Atomic replacement retains `vault.mkvault.bak`; restore retains `vault.mkvault.pre-restore` | `tests/unit/test_vault_storage.py`; `tests/integration/test_vault_fault_injection.py`, `test_backup_restore.py` | No secure deletion; prior copies intentionally remain |
| FR-024/FR-025 restrictive permissions and locking | `src/masterkey/vault/storage.py` creates `0600` files, `0700` directories, exclusive advisory lock | `tests/unit/test_vault_storage.py`; `tests/integration/test_vault_permissions.py` | Mitigated for files this feature creates; pre-existing broader modes are reported, not silently changed |
| FR-026 atomic writes and recovery | Same-directory temp file, `fsync`, atomic rename, directory `fsync`, prior copy, recovery candidates | `tests/unit/test_vault_storage.py`; `tests/integration/test_vault_recovery.py`, `test_vault_fault_injection.py` | Mitigated for tested crash points; untested storage failure modes remain |
| FR-027/FR-028 rollback marker | `src/masterkey/vault/marker.py`, `service.py` | `tests/unit/test_vault_marker.py`; `vault/v1/marker-001` | Best-effort, unauthenticated; missing or foreign markers make no claim |
| FR-038/FR-039 restore | `src/masterkey/backup/service.py`, `vault/service.py` | `tests/integration/test_backup_restore.py` | Replaces content, never merges; pre-restore copy retained; generation bounded |
| FR-040 keyfile export and backup verification | `src/masterkey/backup/keyfile_export.py` | `tests/unit/test_keyfile_export.py` | Exact-byte copy with integrity verification; the keyfile remains a secret |
| FR-041–FR-043 version refusal and migration | `src/masterkey/vault/migration.py`, `envelope.py`, `backup/envelope.py` | `tests/unit/test_vault_migration.py`; `vault/v1/migration-001`; `tests/integration/test_vault_recovery.py` | v1 is a validated no-op; unknown versions and downgrades are refused; no pre-release format accepted |
| FR-045 documentation claims | `specs/002-encrypted-vault-backup/`, `docs/vault-and-backup-spec.md`, this section | Release-review package; quickstart | States only passphrase + original keyfile + encrypted backup + compatible version; loss of either secret is permanent |
| FR-047–FR-049 secret containment and offline operation | No network imports; canary and offline tests | `tests/integration/test_vault_secret_canaries.py`, `test_vault_offline.py` | Mitigated by design and test; host-level capture out of scope |

Feature 002 explicit non-claims:

- MasterKey does **not** protect against a compromised operating system, kernel, hypervisor,
  firmware, or hardware.
- MasterKey does **not** protect against same-user malware, spyware, keyloggers, input-method
  or accessibility capture, screen capture, or shoulder surfing.
- MasterKey does **not** protect against memory scraping, swap, hibernation images, core dumps,
  crash reports, debuggers, or same-user process inspection.
- MasterKey does **not** claim secure deletion; vault prior copies, pre-restore copies, and
  filesystem snapshots can retain old ciphertext.
- MasterKey does **not** prevent filesystem-level rollback, replacement, or deletion. The
  rollback marker is unauthenticated and advisory only.
- MasterKey does **not** provide recovery without the master passphrase, the original keyfile,
  an encrypted backup, and a compatible version. Loss of either secret is permanent loss of
  access.
- MasterKey does **not** protect backups at rest beyond their own two-secret encryption; an
  attacker who obtains both secrets and a backup can decrypt it.

Residual risks R-01 through R-14 remain open for Feature 002 as well. Feature 002 does not
accept any residual risk on the project owner's behalf, and it does not replace independent
cryptographic and source-code review.

## 14. Security Review and Acceptance

Before cryptographic implementation begins, this threat model MUST be reviewed and approved
by the project owner. Before MasterKey is recommended for real-world credentials, it MUST
undergo independent cryptographic and source-code review, automated security testing,
dependency vulnerability checks, recovery testing, and review of the complete generation
algorithm, as required by the constitution.

This draft does not constitute security approval, and it does not claim that the mitigations
are implemented. It records the intended design and its limitations.

## 15. Change Control

This threat model MUST be updated when:

- a cryptographic primitive, format, parameter, or verification mechanism changes;
- a new asset, storage location, or network capability is added;
- a new adversary or attack is identified;
- a residual risk is accepted, reduced, or rejected;
- an independent review finds a gap.

Changes require project-owner review. Changes affecting derivation require an
algorithm-version decision and new test vectors.

## 16. References

- [MasterKey Constitution](../.specify/memory/constitution.md)
- [PROJECT_SPEC.md](../PROJECT_SPEC.md)
- [Feature 001 specification](../specs/001-two-secret-password-generation/spec.md)
- [Cryptographic architecture](cryptographic-architecture.md)
- RFC 9106, Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work
  Applications
- RFC 5869, HMAC-based Extract-and-Expand Key Derivation Function (HKDF)
- RFC 2104, HMAC: Keyed-Hashing for Message Authentication
- NIST SP 800-38D, Galois/Counter Mode (GCM) and GMAC
- OWASP Cryptographic Storage Cheat Sheet and Password Storage Cheat Sheet
- Unicode Standard Annex #15, Unicode Normalization Forms
- Unicode Technical Standard #39, Unicode Security Mechanisms
