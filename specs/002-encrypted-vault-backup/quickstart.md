# Quickstart Validation Guide: Encrypted Vault, Persistent Profiles, and Encrypted Backup

**Feature**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)
**Created**: 2026-12-03
**Status**: Design-stage guide. It describes how the implemented feature will be validated;
it does not authorize implementation.

## Purpose

Provide a single, repeatable validation sequence for Feature 002: vault creation and
unlock, profile persistence with bounded history, backup creation and verification, restore,
recovery from interrupted writes, version refusal, permissions, and secret containment.
Every step is local and offline.

## Prerequisites

- Ubuntu 24.04 LTS, x86_64 or arm64.
- CPython 3.12.x only, with Unicode 15.0.0 tables.
- A clean checkout with the approved dependencies installed from the existing lock files.
- Feature 001 core tests passing in the same environment.
- No real passphrase, keyfile, vault, backup, or generated password is used at any point.
  All test material is synthetic and clearly marked as non-secret.
- Use a disposable temporary directory for every scenario. Never point the validation at a
  real `$HOME` data or state directory.

## Environment setup

```bash
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements-dev.txt
```

Set disposable XDG roots for the validation session:

```bash
export XDG_DATA_HOME="$(mktemp -d)/data"
export XDG_STATE_HOME="$(mktemp -d)/state"
mkdir -p "$XDG_DATA_HOME" "$XDG_STATE_HOME"
```

## Validation sequence

### 1. Static checks

```bash
ruff format --check .
ruff check .
mypy --strict src/masterkey
```

Expected: no formatting changes, no lint findings, no type errors.

### 2. Unit, integration, and vector tests

```bash
pytest tests/unit tests/integration --cov=src/masterkey --cov-report=term-missing
pytest tests/vectors --no-cov
```

Expected:

- All tests pass.
- Project line coverage is at least 90%.
- `src/masterkey/vault/` and `src/masterkey/backup/` reach 100% branch coverage or document
  every justified exclusion.
- The vector manifest digest matches; every gating vector is `approved`; the implementation
  reproduces every expected AAD, ciphertext, tag, and envelope value.

### 3. Vault lifecycle

Using the documented Python API and synthetic fixtures:

1. Create a keyfile and verify the passphrase and keyfile pair with Feature 001.
2. Create a vault. Confirm:
   - one vault artifact exists with mode `0600`;
   - the vault re-reads, decrypts, and validates before success is reported;
   - the rollback marker is created only after the successful open;
   - the envelope contains no plaintext profile data.
3. Close and unlock the vault with the same two secrets. Confirm the content is identical.
4. Unlock with a wrong passphrase, a different keyfile, and a single altered byte in the
   nonce, ciphertext, tag, and each AAD-bound metadata field. Confirm every case returns the
   generic vault authentication error and no plaintext.
5. Present an oversized vault file, an unsupported envelope version, and an unsupported
   content version. Confirm each is rejected before decryption where applicable and that no
   content is returned. Attempt a write whose clock would move `updated_at` backward and
   confirm validation refuses it while leaving the previous vault intact.
6. With valid secrets but no vault file, request a password for a manually entered profile.
   Confirm generation succeeds and the missing vault is not reported as an authentication
   failure.

### 4. Profiles and bounded history

1. Add several profiles with valid service, account, and policy fields. Confirm each has a
   lowercase UUIDv4, timestamps, `algorithm_version = 1`, `profile_version = 1`, and an
   empty history.
2. Restart the application and confirm all profiles are present.
3. Edit one profile repeatedly. Confirm `profile_version` increases by one per
   derivation-relevant change, the previous values appear in history, and history never
   exceeds 50 snapshots.
4. Make a preference-only change. Confirm no profile version increment and no history entry.
5. Add a profile whose canonical service and account match an existing profile except for
   case or surrounding whitespace. Confirm the application warns about the likely duplicate
   and stores the display text as entered.
6. Reach 10,000 profiles. Confirm the next addition is refused atomically and the vault is
   unchanged.
7. Confirm a policy with 256 excluded characters is accepted and one with 257 is rejected.
8. Generate a password for a stored profile. Confirm it uses the stored policy and algorithm
   version and matches generation from the equivalent manually entered profile.

### 5. Backup create and verify

1. Create a backup from a populated, unlocked vault. Confirm:
   - `backup_counter` increments and persists;
   - the vault `generation` advances by exactly one and `updated_at` advances because
     persisting the counter is a content write;
   - one backup artifact is written with mode `0600` into a `0700` directory;
   - the backup re-reads, decrypts, and validates before success is reported;
   - the reported path, time, and source generation are correct and contain no secrets.
2. Verify the backup with the correct two secrets. Confirm it reports the source vault,
   source generation, creation time, and a non-secret content summary, and that the live
   vault and marker are unchanged.
3. Verify with a wrong passphrase, a different keyfile, and a tampered file. Confirm each
   fails generically without modifying the live vault or marker.
4. Attempt a backup from a vault that failed validation or could not be unlocked. Confirm
   the backup is refused and the vault and any previous backup remain intact.
5. With the backup counter one increment away from `2^32`, attempt another backup. Confirm
   it is refused rather than reusing the bounded encryption budget.

### 6. Restore

1. Populate a vault, create a backup, then change the live vault.
2. Restore the backup. Confirm the application shows the backup time and source generation
   and requires explicit confirmation.
3. On confirmation, confirm:
   - the content matches the backup;
   - `vault.mkvault.pre-restore` exists with mode `0600`;
   - the current `vault_id` is preserved;
   - `generation` is greater than both the current and source generations;
   - `updated_at` is set to now;
   - `backup_counter` is the greater of the two values;
   - the marker reflects the accepted state.
4. Attempt a restore from a backup encrypted under a different keyfile. Confirm it fails
   closed and leaves the current vault unchanged.
5. Attempt a restore whose content metadata does not match the envelope `source`. Confirm it
   is rejected as damaged.
6. Interrupt a restore between the pre-restore copy and the new write. Confirm the previous
   vault or the pre-restore copy is recoverable and the application does not silently start
   with empty content.
7. Generate a password for a restored profile. Confirm it matches the restored policy and
   algorithm version.

### 7. Interrupted writes, stale copies, and versions

1. Simulate a crash at every step of the atomic write sequence. Confirm 100% of cases leave
   either the previous vault or the new vault usable and no empty vault.
2. Remove the current vault but leave a valid `vault.mkvault.bak`. Confirm the application
   offers recovery and does not silently create an empty vault.
3. Present a vault generation lower than the marker generation for the same `vault_id`.
   Confirm the warning and explicit confirmation; declining loads no content.
4. Present a missing marker and a different-`vault_id` marker. Confirm no rollback claim and
   that the marker is initialized only after a successful open.
5. Present an unknown envelope or content version. Confirm refusal and no fallback.
6. Attempt a downgrade. Confirm it is refused with a clear message and no artifact is
   modified.
7. Perform an explicit migration with a supported test-only fixture. Confirm the
   pre-migration artifact is retained with mode `0600`, the source is not modified in place,
   and vault identity, profile identifiers, versions, and history are preserved.
8. Change a profile's algorithm version. Confirm the warning, explicit confirmation, new
   profile version, and changed password.
9. Replace the keyfile. Confirm the vault and backups are re-encrypted, the old keyfile is
   retained for old backups, and the warning that old backups are unreadable without it.

### 8. Permissions and recovery copies

```bash
find "$XDG_DATA_HOME/masterkey" "$XDG_STATE_HOME/masterkey" -type f -printf '%m %p\n'
find "$XDG_DATA_HOME/masterkey" "$XDG_STATE_HOME/masterkey" -type d -printf '%m %p\n'
```

Expected: every created file is `600`; every created directory is `700`. Broader
permissions on pre-existing files produce a warning and an offer to fix, not a silent
change.

### 9. Secret-leak and offline checks

```bash
detect-secrets-hook --baseline .secrets.baseline $(git ls-files)
pytest tests/integration/test_vault_secret_canaries.py --no-cov
pytest tests/integration/test_vault_offline.py --no-cov
pip-audit --requirement requirements.txt
```

Expected:

- Zero occurrences of the synthetic passphrase, raw keyfile hex, derived keys, decrypted
  content, or generated passwords in vault envelopes, backups, marker files, temporary
  files, logs, exception messages, or diagnostic output.
- No outbound connection attempt.
- No known dependency vulnerability.

## Pass criteria

- All commands above succeed.
- Every vault, backup, marker, lock, pre-restore, and pre-migration file is mode `0600`;
  every created directory is mode `0700`.
- Every interrupted write leaves a usable vault; no case starts empty without telling the
  user.
- Every wrong-secret or tampered input returns the generic authentication failure and no
  plaintext.
- Restore always produces a generation greater than both the current and source
  generations, or is refused before writing when the bound would be exceeded.
- No secret appears in any persisted artifact, log, or error message.
- Unknown versions and downgrade requests are refused without modifying an artifact.

## Known limitations

- The rollback marker is best-effort and is not authenticated; a filesystem-level attacker
  can alter or delete it.
- Python memory, swap, core dumps, and crash reporters cannot be fully controlled; the
  application does not claim guaranteed secure erasure.
- PowerShell, SSD remanence, filesystem snapshots, and same-user malware are documented
  limitations, not solvable by this feature.
- Independent cryptographic and source-code security review remains required before
  real-world credential use.
