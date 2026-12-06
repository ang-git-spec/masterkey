# Quickstart Validation Guide: Two-Secret Password Generation

**Feature**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)
**Created**: 2026-12-03
**Status**: Design-stage guide. It describes how the implemented core will be validated; it
does not authorize implementation.

## Purpose

Provide a single, repeatable validation sequence for the Feature 001 core: keyfile creation,
two-secret verification, identifier canonicalization, policy validation, and deterministic
password generation. Every step is local and offline.

## Prerequisites

- Ubuntu 24.04 LTS, x86_64 or arm64.
- CPython 3.12.x only.
- A clean checkout with the approved dependencies installed from the lock files.
- No real passphrase, keyfile, or generated password is used at any point. All test
  material is synthetic and clearly marked as non-secret.

## Environment setup

```bash
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements-dev.txt
```

Do not run setup with network access enabled for the validation session if the offline test
is part of the run; the offline test itself asserts that no outbound connection is attempted.

## Validation sequence

### 1. Static checks

```bash
ruff format --check .
ruff check .
mypy --strict src/masterkey
```

Expected: no formatting changes, no lint findings, no type errors.

### 2. Unit and integration tests

```bash
pytest tests/unit tests/integration --cov=src/masterkey --cov-report=term-missing
```

Expected: all tests pass, project line coverage at least 90%, and 100% branch coverage for
`crypto/`, `policy/`, `keyfile/`, and `generation/`. The suite also asserts that
`unicodedata.unidata_version` equals the approved Unicode 15.0.0 tables and fails closed on a
mismatch.

### 3. Independent vectors

```bash
pytest tests/vectors --no-cov
```

Expected: the manifest digest matches, every vector is `approved`, and the implementation
reproduces every expected value. Vectors are produced by
`tests/vectors/tools/`, which MUST NOT import `src/masterkey`. The SC-011 statistics gate
uses the committed critical values in `tests/vectors/v1/statistics.json`.

### 4. Deterministic generation check

Using the documented Python API and synthetic fixtures:

1. Create a keyfile in a temporary directory with mode `0600`, measuring the elapsed time
   from start to first generated password (the SC-009 proxy; target under 2 minutes).
2. Verify the passphrase and keyfile pair; confirm `VerificationResult.ok` is true.
3. Confirm a passphrase below 12 code points is rejected, a 12-space passphrase is accepted
   with a non-blocking weak warning, and a strong passphrase produces no warning.
4. Generate a password for a fixed service, account, and policy.
5. Generate again with the same inputs in a fresh process; confirm the values are identical.
6. Change exactly one of passphrase, keyfile, service, account, policy, or algorithm version;
   confirm the result changes or the request is refused.
7. Confirm the keyfile contains exactly 144 bytes and that copying those bytes to another
   directory still verifies.

### 5. Negative checks

- Wrong passphrase: generic authentication failure, no password, no distinction from a wrong
  keyfile.
- Wrong keyfile: same generic failure.
- Truncated, corrupted, empty, or arbitrary file: rejected before generation.
- Unsupported keyfile format or algorithm version: refused, no fallback.
- Impossible policy: rejected before generation with an actionable, non-secret message.

### 6. Secret-leak checks

```bash
detect-secrets-hook --baseline .secrets.baseline $(git ls-files)
```

Also inspect test output and temporary directories for the synthetic passphrase, raw keyfile
hex, and generated password. Expected: zero occurrences outside the in-memory test scope.

### 7. Dependency and offline checks

```bash
pip-audit --requirement requirements.txt
pytest tests/integration/test_offline.py --no-cov
```

Expected: no known vulnerabilities and no outbound connection attempts.

## Pass criteria

- All commands above succeed.
- No generated password, passphrase, keyfile bytes, or derived key appears in a persisted
  file, log, or diagnostic message.
- The same inputs reproduce the same password on a second compatible installation using only
  the passphrase and the 144-byte keyfile.
- The SC-011 chi-square test passes at family-wise α = 0.001 with the committed critical
  values.
- Any failure produces no password and a stable, non-secret error category.

## Known limitations

- Python memory, swap, core dumps, and crash reporters cannot be fully controlled.
- The embedded integrity tag detects accidental corruption, not a deliberate keyfile rewrite.
- Independent security review remains required before real-world use.
