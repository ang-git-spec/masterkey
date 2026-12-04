# Contracts: PySide6 Desktop Application

No new external network/API contracts are introduced by this feature.

This feature is a local desktop GUI shell that orchestrates existing in-process Python APIs from Feature 001 and Feature 002 (`masterkey.keyfile`, `masterkey.generation`, `masterkey.vault`, `masterkey.backup`, `masterkey.policy`, `masterkey.identity`).

Constraints:
- Local-only operation (no cloud/network/telemetry).
- No new cryptographic/storage format; Feature 001/002 formats remain authoritative.
- GUI must not expose secrets in logs/errors and must clear sensitive UI state on lock/exit.

If a future feature introduces an external interface, add a versioned contract here before implementation.
