# Contract: Storage Layout, Locking, Atomic Writes, and Recovery

**Feature**: [../spec.md](../spec.md) | **Plan**: [../plan.md](../plan.md)
**Created**: 2026-12-03
**Status**: Design contract. No implementation code is defined here.

This contract defines the local filesystem boundary, permissions, advisory locking, atomic
write sequence, rollback marker, and recovery behavior. The authoritative source is
[`docs/vault-and-backup-spec.md`](../../../docs/vault-and-backup-spec.md) Section 7.

## Paths

Paths are resolved from the XDG base-directory environment with documented fallbacks. They
are never derived from service or account identifiers.

| Artifact | Default path | Mode |
|---|---|---|
| Vault | `$XDG_DATA_HOME/masterkey/vault.mkvault` (fallback `~/.local/share/masterkey/vault.mkvault`) | `0600` |
| Prior vault copy | `vault.mkvault.bak` beside the vault | `0600` |
| Backups | `$XDG_DATA_HOME/masterkey/backups/<backup_id>.mkbackup` | `0600` files, `0700` directory |
| Rollback marker | `$XDG_STATE_HOME/masterkey/last-seen.json` (fallback `~/.local/state/masterkey/last-seen.json`) | `0600` |
| Lock file | `vault.lock` beside the vault | `0600` |
| Pre-restore copy | `vault.mkvault.pre-restore` beside the vault | `0600` |
| Pre-migration copy | `vault.mkvault.pre-migration-v<N>` beside the vault | `0600` |

Rules:

- Create containing directories with mode `0700`.
- Create files with mode `0600` using exclusive creation where applicable.
- Broader permissions on an existing file produce a warning and an offer to fix; the system
  MUST NOT silently change permissions on files it did not create.
- The user MAY choose another local data directory; the relative names remain.
- Paths MUST NOT be derived from service names, account names, or profile identifiers.

## Advisory lock

The application MUST hold an exclusive advisory lock for the duration of every
read-modify-write cycle.

- Use Linux `fcntl.flock` on `vault.lock` with `LOCK_EX | LOCK_NB`.
- Keep the file descriptor open for the whole cycle and release it in a `finally` block.
- A contention failure raises `StorageError` with the fixed message "The vault is in use."
- A read-only open MAY use a shared lock only if the platform supports it correctly;
  otherwise it uses the exclusive lock.
- The lock file itself is created with mode `0600`.

A second application instance MUST fail with a clear "vault is in use" error rather than
risk a lost update.

## Atomic write sequence

1. Acquire the exclusive advisory lock.
2. Create a temporary file in the vault directory with mode `0600`, using exclusive
   creation and a random suffix, for example `.vault.tmp.<16 hex>`.
3. Write the complete envelope, flush, and `fsync` the temporary file.
4. If a current vault exists, rename it to `vault.mkvault.bak` (replacing any older prior
   copy), then `fsync` the directory.
5. Rename the temporary file to the vault path, then `fsync` the directory.
6. Release the lock.
7. Re-read, decrypt, and validate the artifact before reporting success.
8. Update the rollback marker only after success.

Rules:

- A failed write MUST leave the previous vault usable and MUST NOT advance the marker.
- A failed write MUST remove its own temporary file when possible.
- The `.bak` file MUST NOT be deleted automatically; it is the last valid state.
- Leftover temporary files are removed only when they match the documented temporary naming
  pattern and are not the current vault.

## Crash recovery

- If the vault is missing and `vault.mkvault.bak` exists, the application MUST offer to
  restore it and MUST NOT silently start with an empty vault.
- A crash between steps 4 and 5 leaves the previous vault as `.bak` and no current vault;
  recovery restores it.
- A crash after step 5 leaves a valid current vault and a valid prior copy.
- A corrupted vault, prior copy, or backup MUST NOT be overwritten or deleted automatically;
  the user decides whether to restore.
- A missing vault is recoverable only when a prior copy or an encrypted backup exists.

## Rollback marker

The marker is a separate local file, not part of the vault.

```json
{
  "marker_version": 1,
  "vault_id": "<32 lowercase hex characters>",
  "generation": 42,
  "updated_unix": 1764835200
}
```

Behavior:

- Store with `0600` in the application state directory.
- After a successful unlock or write, update the marker to the current `vault_id` and
  `generation`.
- On open, if the marker's `vault_id` matches and the vault's `generation` is lower than
  the marker's, warn that the vault appears older than the last version used and require
  explicit confirmation before loading. Declining aborts the open. If the user confirms,
  update the marker to the loaded generation, recording the accepted state.
- If the marker is missing or has a different `vault_id`, make no rollback claim; initialize
  the marker only after a successful open.
- The marker is not authenticated and can be rolled back or deleted by an attacker with
  filesystem access. It is best-effort only and MUST NOT be described as rollback
  protection.

## Backup destination

- The default backup directory is `$XDG_DATA_HOME/masterkey/backups` with mode `0700`.
- A backup file is `$XDG_DATA_HOME/masterkey/backups/<backup_id>.mkbackup` with mode
  `0600`.
- Backup creation uses the same atomic-write discipline as the vault, including a
  temporary file in the destination directory and a directory `fsync`.
- A failed backup MUST leave the vault and any previous backup intact.
- Backups are not pruned automatically in version 1.0.

## Restore and migration copies

- Before replacing live content, preserve the current vault as
  `vault.mkvault.pre-restore` with mode `0600`.
- Before migration, preserve the old artifact as `vault.mkvault.pre-migration-v<N>` with
  mode `0600` until the user confirms success.
- These copies are recovery artifacts, not additional vaults. They are not opened
  automatically, are never merged into live content, and are never deleted automatically.

## Permission checks

- Every created vault, backup, marker, lock, pre-restore, and pre-migration file is created
  with mode `0600`.
- Every created directory is created with mode `0700`.
- Permission checks are part of the integration suite and are asserted on the actual
  filesystem, not only on the intended mode constants.

## Secret handling on disk

- No plaintext vault content, decrypted profile, derived key, passphrase, or generated
  password is written to a cache, temporary file, log, or diagnostic artifact.
- Temporary files contain only the complete encrypted envelope or a complete backup
  envelope.
- Cleanup removes only files that match the documented naming pattern and are not the
  current vault or a retained recovery copy.
