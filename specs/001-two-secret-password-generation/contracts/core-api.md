# Contract: Core API

**Feature**: [../spec.md](../spec.md) | **Plan**: [../plan.md](../plan.md)
**Created**: 2026-12-03
**Status**: Design contract. No implementation code is defined here.

This contract defines the public Python interface of the Feature 001 core. The future GUI,
tests, and independent tools consume this interface. Implementations MUST satisfy it, and
MUST NOT add a network, persistence, or GUI dependency to it.

## Package boundary

```text
masterkey/
├── crypto/        # Argon2id, HKDF, HMAC
├── identity/      # idnorm-v1
├── policy/        # model, validation, encoding
├── keyfile/       # MKEYFILE v1
├── generation/    # pwdgen-v1
├── profiles/      # in-memory profile versioning
├── data/          # bundled weak_passphrases.txt and its provenance README
├── constants.py   # labels, versions, limits
├── errors.py      # typed errors
├── secrets.py     # Passphrase wrapper, redaction, assess_passphrase
└── versioning.py  # algorithm and keyfile version dispatch
```

The package MUST NOT import PySide6, `requests`, `urllib`, `socket`, or any network or GUI
module. Importing the core MUST NOT create files, read the user's home directory, or start
threads.

## Secret types

```python
class Passphrase:
    """Opaque wrapper for a master passphrase.

    The value is stored as NFC UTF-8 bytes in a mutable buffer. It is never
    returned by repr(), str(), or an exception message. close() overwrites the
    buffer on a best-effort basis; Python may retain copies in memory, swap, or
    crash dumps, so erasure is not guaranteed.
    """

    @classmethod
    def from_text(cls, text: str) -> "Passphrase": ...
    def close(self) -> None: ...


@dataclass(frozen=True)
class PassphraseWarning:
    is_weak: bool
    reasons: tuple[str, ...]  # stable codes only; never contains the secret


def assess_passphrase(passphrase: Passphrase) -> PassphraseWarning: ...
```

`Passphrase.from_text` validates the `MasterPassphrase.text` constraint: 12–1024 code
points and at most 4096 UTF-8 bytes on the input before NFC, with no trimming. It applies
NFC and stores the NFC UTF-8 bytes. `assess_passphrase` applies the documented R-16
heuristics and returns a warning; a weak-but-valid passphrase is reported through the
warning result, never by raising or rejecting.

## Keyfile types

```python
@dataclass(frozen=True)
class KdfParams:
    time_cost: int          # 3–10
    memory_cost: int        # 65536–1048576, multiple of 1024
    parallelism: int        # 1–8


@dataclass(frozen=True)
class Keyfile:
    magic: bytes            # b"MKEYFILE"
    format_version: int     # 1
    flags: int              # 0
    kdf_id: int             # 1
    kdf_version: int        # 19
    time_cost: int
    memory_cost: int
    parallelism: int
    salt: bytes             # 16 bytes
    key_material: bytes     # 32 bytes
    verification_tag: bytes # 32 bytes
    integrity_tag: bytes    # 32 bytes

    def to_bytes(self) -> bytes: ...   # exactly 144 bytes
```

All field constraints are canonical in
[`data-model.md`](../data-model.md) under `Keyfile.*` and
[`contracts/keyfile-format.md`](keyfile-format.md).

## Functions

### Keyfile lifecycle

```python
def create_keyfile(
    passphrase: Passphrase,
    path: Path,
    params: KdfParams | None = None,
) -> Keyfile: ...

def load_keyfile(path: Path) -> Keyfile: ...

def verify_keyfile(
    keyfile: Keyfile,
    passphrase: Passphrase,
) -> VerificationResult: ...
```

- `create_keyfile` generates the salt and key material with `secrets.token_bytes`, derives
  the tags, writes atomically with mode `0600`, re-reads, validates, and verifies before
  returning. On any failure it raises and leaves no usable keyfile.
- `load_keyfile` performs a bounded read of exactly 144 bytes, validates structure, and
  verifies the integrity tag. It does not require the passphrase and does not return key
  material to callers beyond the `Keyfile` value.
- `verify_keyfile` derives `K_pw`, recomputes the verification tag, and returns a
  `VerificationResult`. It does not generate a password.

### Identifier canonicalization

```python
def canonicalize_service(text: str) -> bytes: ...
def canonicalize_account(text: str) -> bytes: ...
```

Both apply `idnorm-v1` exactly. They raise `IdentifierError` with a stable code for empty,
over-length, or control-character input. They never return partial output.

### Policy

```python
def validate_policy(policy: PasswordPolicy) -> None: ...
def encode_policy(policy: PasswordPolicy) -> bytes: ...
```

`validate_policy` raises `PolicyError` on the first violation in the documented order.
`encode_policy` validates first and returns the canonical `policy-encode-v1` bytes (9–1033
bytes). It never clamps or repairs a policy.

### Generation

```python
def generate_password(
    keyfile: Keyfile,
    passphrase: Passphrase,
    profile: ServiceProfile,
) -> GeneratedPassword: ...
```

- `generate_password` is the only public generation entry point. It verifies both secrets,
  canonicalizes the identifiers, validates and encodes the policy, checks version support,
  derives `K_gen`, and generates.
- `masterkey.generation.generator._generate_from_request(request)` is an internal,
  test-only seam used to check committed vectors. It is not exported from `masterkey`, is
  not part of the public API, and MUST NOT be called by the GUI or by application code. A
  `GenerationRequest` is constructed only after keyfile integrity, passphrase verification,
  and version support have passed.
- Neither function persists, logs, caches, or returns a password on failure.

### Profile versioning

```python
@dataclass(frozen=True)
class ProfileChange:
    requires_confirmation: bool
    new_profile_version: int
    reason: str


def plan_profile_change(
    profile: ServiceProfile,
    *,
    service: str | None = None,
    account: str | None = None,
    policy: PasswordPolicy | None = None,
    algorithm_version: int | None = None,
) -> ProfileChange: ...

def apply_profile_change(
    profile: ServiceProfile,
    change: ProfileChange,
    *,
    confirmed: bool,
) -> ServiceProfile: ...
```

`plan_profile_change` detects derivation-relevant changes by comparing canonical bytes, not
display text. It returns `requires_confirmation=True` and the incremented version for a
derivation-relevant change. `apply_profile_change` refuses to apply a change that requires
confirmation unless `confirmed=True`.

## Result and error types

```python
@dataclass(frozen=True)
class VerificationResult:
    ok: bool
    error: Literal[
        "none",
        "keyfile_format",
        "keyfile_integrity",
        "authentication",
        "unsupported_version",
    ]


class MasterKeyError(Exception):
    code: str
    user_message: str


class PassphraseError(MasterKeyError): ...
class IdentifierError(MasterKeyError): ...
class PolicyError(MasterKeyError): ...
class KeyfileFormatError(MasterKeyError): ...
class KeyfileIntegrityError(MasterKeyError): ...
class AuthenticationError(MasterKeyError): ...
class UnsupportedVersionError(MasterKeyError): ...
class StorageError(MasterKeyError): ...
```

Rules:

- `AuthenticationError.user_message` is exactly the generic message in architecture Section
  15.3. It never distinguishes passphrase from keyfile.
- Exceptions never contain the passphrase, key material, derived keys, generated passwords,
  nonces, or offsets.
- Every error path fails closed: no password is returned, displayed, or written.

## Invariants

1. Both secrets are required for `generate_password`; neither alone is sufficient.
2. Verification is independent of the vault and of any profile store.
3. Identical inputs and algorithm version produce identical output.
4. A changed secret, identifier, policy byte, or algorithm version changes the output,
   except with negligible probability.
5. No function writes a generated password or derived key to persistent storage.
6. No function makes a network call.
7. Tag comparisons use `hmac.compare_digest`.
8. Unsupported versions raise `UnsupportedVersionError`; they never fall back.
9. The public package exposes no function that generates a password from raw `K_gen`. The
   only generation entry point exported by `masterkey` is `generate_password`.

## Threading

The core is synchronous. Argon2id may block for 0.5–1.0 seconds. The future GUI MUST call
the core from a worker thread and MUST NOT block its event loop. The core does not create
threads and does not import Qt.
