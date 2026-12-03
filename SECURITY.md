# Security Policy

## Project status and security review

MasterKey is in **Phase 2 — Specifications and Security Architecture**. No application code
exists yet, and the project has **not** completed an independent cryptographic architecture
review or an independent source-code security review.

Do not use MasterKey for real credentials until:

- the Feature 001 plan, security checklist, and tasks are approved,
- the implementation is complete and validated, and
- independent security review and recovery testing are complete.

## Supported versions

No released version is supported. The planned initial target is MasterKey 1.0 on Ubuntu
24.04 LTS with CPython 3.12.x and Unicode 15.0.0 tables.

## Reporting a vulnerability

- Report suspected vulnerabilities privately to the project owner through the repository's
  private communication channel. Do not open a public issue that contains exploit details.
- Never include a real master passphrase, keyfile, vault, backup, or generated password in a
  report, log, screenshot, or test case. Reproduce with synthetic, clearly non-secret data.
- Include the affected version or commit, the platform, the steps to reproduce, and the
  impact you observed.
- Do not test against systems or data you do not own or have permission to test.

Because the project is pre-implementation, reports will be triaged against the approved
specifications and threat model.

## Security model

MasterKey is designed to operate locally and offline. It combines a user-remembered master
passphrase with an independent random keyfile. The design intends to:

- derive keys with Argon2id using versioned, approved parameters,
- separate keys and streams with versioned domain-separation labels,
- verify the passphrase-keyfile pair with an embedded verification record,
- generate passwords deterministically from explicit, versioned inputs,
- fail closed and return no password on any error, and
- keep secrets out of logs, diagnostics, configuration, and source control.

Generated passwords are transient. MasterKey does not store them. Keyfile and vault files
are intended to use restrictive permissions and atomic writes.

## Explicit limitations

MasterKey does not and will not claim protection against:

- a compromised operating system, firmware, or hypervisor,
- malware, spyware, or a compromised Python runtime or dependency,
- keyloggers, screen capture, or clipboard monitors,
- physical access, memory forensics, swap inspection, or core dumps,
- an attacker who knows or guesses both secrets, or
- weaknesses in third-party services where a generated password is used.

Python memory, swap, core dumps, and crash reporters cannot be fully controlled. Best-effort
buffer overwrites do not guarantee erasure. Documentation states these limitations rather
than implying protection that the design cannot provide.

## Dependency and disclosure policy

Dependencies are pinned through lock files and scanned for known vulnerabilities in CI.
Security-sensitive failures block release. Security documentation is versioned with the
project. Independent review is a release gate and is not replaced by automated tests or
convergence reports.
