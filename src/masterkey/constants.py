"""Approved constants, version identifiers, labels, and limits for MasterKey v1.

This module contains no logic and imports nothing from the rest of the package. Every
value here is part of a versioned on-disk or derivation format; changing any of them
requires a new format or algorithm version and new test vectors.
"""

from __future__ import annotations

from typing import Final

# ---------------------------------------------------------------------------
# Runtime and format versions
# ---------------------------------------------------------------------------

UNICODE_VERSION: Final[str] = "15.0.0"
"""The only Unicode table version accepted by ``idnorm-v1``."""

IDNORM_VERSION: Final[str] = "idnorm-v1"
POLICY_ENCODING_VERSION: Final[str] = "policy-encode-v1"
PWDGEN_VERSION: Final[str] = "pwdgen-v1"

KEYFILE_MAGIC: Final[bytes] = b"MKEYFILE"
KEYFILE_FORMAT_VERSION: Final[int] = 1
KEYFILE_KDF_ID_ARGON2ID: Final[int] = 1
KEYFILE_KDF_VERSION_ARGON2ID: Final[int] = 19
KEYFILE_SIZE: Final[int] = 144

ALGORITHM_VERSION_V1: Final[int] = 1

# ---------------------------------------------------------------------------
# Keyfile byte offsets (architecture Section 7.1)
# ---------------------------------------------------------------------------

OFFSET_MAGIC: Final[int] = 0
OFFSET_FORMAT_VERSION: Final[int] = 8
OFFSET_FLAGS: Final[int] = 10
OFFSET_KDF_ID: Final[int] = 12
OFFSET_KDF_VERSION: Final[int] = 13
OFFSET_RESERVED_HEADER: Final[int] = 14
OFFSET_TIME_COST: Final[int] = 16
OFFSET_MEMORY_COST: Final[int] = 20
OFFSET_PARALLELISM: Final[int] = 24
OFFSET_RESERVED_TAIL: Final[int] = 25
OFFSET_SALT: Final[int] = 32
OFFSET_KEY_MATERIAL: Final[int] = 48
OFFSET_VERIFICATION_TAG: Final[int] = 80
OFFSET_INTEGRITY_TAG: Final[int] = 112

VERIFICATION_COVERED_BYTES: Final[int] = 80
INTEGRITY_COVERED_BYTES: Final[int] = 112

SALT_SIZE: Final[int] = 16
KEY_MATERIAL_SIZE: Final[int] = 32
TAG_SIZE: Final[int] = 32

# ---------------------------------------------------------------------------
# Argon2id parameters (architecture Section 8)
# ---------------------------------------------------------------------------

KDF_DEFAULT_TIME_COST: Final[int] = 3
KDF_DEFAULT_MEMORY_COST: Final[int] = 65536
KDF_DEFAULT_PARALLELISM: Final[int] = 4

KDF_MIN_TIME_COST: Final[int] = 3
KDF_MAX_TIME_COST: Final[int] = 10
KDF_MIN_MEMORY_COST: Final[int] = 65536
KDF_MAX_MEMORY_COST: Final[int] = 1048576
KDF_MEMORY_COST_GRANULARITY: Final[int] = 1024
KDF_MIN_PARALLELISM: Final[int] = 1
KDF_MAX_PARALLELISM: Final[int] = 8

# ---------------------------------------------------------------------------
# Domain-separation labels (architecture Section 9.2)
# ---------------------------------------------------------------------------

LABEL_HKDF_SALT_PREFIX: Final[bytes] = b"MasterKey/v1/hkdf-salt"
LABEL_KEYFILE_INTEGRITY: Final[bytes] = b"MasterKey/v1/keyfile-integrity"
LABEL_KEYFILE_VERIFICATION: Final[bytes] = b"MasterKey/v1/keyfile-verification"
LABEL_PASSWORD_GENERATION: Final[bytes] = b"MasterKey/v1/password-generation"
LABEL_PASSWORD_STREAM: Final[bytes] = b"MasterKey/v1/password-stream"
LABEL_KEYFILE_INTEGRITY_TAG: Final[bytes] = b"MasterKey/v1/keyfile-integrity-tag"
LABEL_KEYFILE_VERIFICATION_TAG: Final[bytes] = b"MasterKey/v1/keyfile-verification-tag"

# ---------------------------------------------------------------------------
# Passphrase and identifier limits
# ---------------------------------------------------------------------------

PASSPHRASE_MIN_CODEPOINTS: Final[int] = 12
PASSPHRASE_MAX_CODEPOINTS: Final[int] = 1024
PASSPHRASE_MAX_BYTES: Final[int] = 4096

SERVICE_MAX_CODEPOINTS: Final[int] = 256
ACCOUNT_MAX_CODEPOINTS: Final[int] = 320
IDENTIFIER_MAX_CANONICAL_BYTES: Final[int] = 4096

# ---------------------------------------------------------------------------
# Policy limits and character sets (architecture Section 12.2)
# ---------------------------------------------------------------------------

POLICY_MIN_LENGTH: Final[int] = 8
POLICY_MAX_LENGTH: Final[int] = 128
POLICY_DEFAULT_LENGTH: Final[int] = 16
POLICY_MAX_EXCLUSIONS: Final[int] = 256
POLICY_MIN_CANONICAL_BYTES: Final[int] = 9
POLICY_MAX_CANONICAL_BYTES: Final[int] = 9 + 4 * POLICY_MAX_EXCLUSIONS
SYMBOL_SET_ID_V1: Final[int] = 1

CATEGORY_UPPER: Final[str] = "upper"
CATEGORY_LOWER: Final[str] = "lower"
CATEGORY_DIGITS: Final[str] = "digits"
CATEGORY_SYMBOLS: Final[str] = "symbols"
CATEGORY_ORDER: Final[tuple[str, ...]] = (
    CATEGORY_UPPER,
    CATEGORY_LOWER,
    CATEGORY_DIGITS,
    CATEGORY_SYMBOLS,
)

UPPERCASE_SET: Final[str] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
LOWERCASE_SET: Final[str] = "abcdefghijklmnopqrstuvwxyz"
DIGITS_SET: Final[str] = "0123456789"
SYMBOLS_SET: Final[str] = "!#$%&()*+,-./:;<=>?@[]^_{|}~"

CATEGORY_SETS: Final[dict[str, str]] = {
    CATEGORY_UPPER: UPPERCASE_SET,
    CATEGORY_LOWER: LOWERCASE_SET,
    CATEGORY_DIGITS: DIGITS_SET,
    CATEGORY_SYMBOLS: SYMBOLS_SET,
}

# ---------------------------------------------------------------------------
# Unicode White_Space property (research decision R-05)
# ---------------------------------------------------------------------------

WHITE_SPACE_CODEPOINTS: Final[frozenset[int]] = frozenset(
    {
        *range(0x0009, 0x000E),
        0x0020,
        0x0085,
        0x00A0,
        0x1680,
        *range(0x2000, 0x200B),
        0x2028,
        0x2029,
        0x202F,
        0x205F,
        0x3000,
    }
)

# ---------------------------------------------------------------------------
# Generation stream constants
# ---------------------------------------------------------------------------

STREAM_PHASE_FILL: Final[int] = 0x01
STREAM_PHASE_SHUFFLE: Final[int] = 0x02
STREAM_BLOCK_SIZE: Final[int] = 32
STREAM_WORD_SIZE: Final[int] = 4
STREAM_WORDS_PER_BLOCK: Final[int] = STREAM_BLOCK_SIZE // STREAM_WORD_SIZE
UINT32_SPACE: Final[int] = 2**32

# ---------------------------------------------------------------------------
# Feature 002: encrypted vault, content, and backup formats
# ---------------------------------------------------------------------------

VAULT_FORMAT: Final[str] = "MKEYVAULT"
VAULT_ENVELOPE_VERSION: Final[int] = 1
VAULT_CONTENT_VERSION: Final[int] = 1
VAULT_CIPHER: Final[str] = "AES-256-GCM"
VAULT_FORMAT_ID: Final[str] = "vault-format-v1"
VAULT_CONTENT_ID: Final[str] = "vault-content-v1"

BACKUP_FORMAT: Final[str] = "MKEYBACKUP"
BACKUP_ENVELOPE_VERSION: Final[int] = 1
BACKUP_FORMAT_ID: Final[str] = "backup-format-v1"
BACKUP_CIPHER: Final[str] = "AES-256-GCM"

ROLLBACK_MARKER_VERSION: Final[int] = 1

LABEL_VAULT_ENCRYPTION: Final[bytes] = b"MasterKey/v1/vault-encryption"
LABEL_BACKUP_ENCRYPTION: Final[bytes] = b"MasterKey/v1/backup-encryption"
LABEL_VAULT_AAD: Final[bytes] = b"MasterKey/v1/vault-aad"
LABEL_BACKUP_AAD: Final[bytes] = b"MasterKey/v1/backup-aad"

VAULT_AAD_SIZE: Final[int] = 91
BACKUP_AAD_SIZE: Final[int] = 116

AEAD_KEY_SIZE: Final[int] = 32
AEAD_NONCE_SIZE: Final[int] = 12
AEAD_TAG_SIZE: Final[int] = 16

VAULT_MAX_FILE_BYTES: Final[int] = 24 * 1024 * 1024
BACKUP_MAX_FILE_BYTES: Final[int] = 24 * 1024 * 1024
VAULT_MAX_CONTENT_BYTES: Final[int] = 16 * 1024 * 1024

MAX_PROFILES: Final[int] = 10_000
MAX_PROFILE_HISTORY: Final[int] = 50
MAX_GENERATION: Final[int] = UINT32_SPACE - 1
MAX_BACKUP_COUNTER: Final[int] = UINT32_SPACE - 1
GENERATION_MIN: Final[int] = 1
BACKUP_COUNTER_MIN: Final[int] = 0

TIMESTAMP_FORMAT: Final[str] = "%Y-%m-%dT%H:%M:%SZ"
TIMESTAMP_PATTERN: Final[str] = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$"

DEFAULT_CLIPBOARD_CLEAR_SECONDS: Final[int] = 30
DEFAULT_LOCK_TIMEOUT_SECONDS: Final[int] = 300
DEFAULT_REVEAL_TIMEOUT_SECONDS: Final[int] = 15
MAX_CLIPBOARD_CLEAR_SECONDS: Final[int] = 3600
MAX_LOCK_TIMEOUT_SECONDS: Final[int] = 86400
MAX_REVEAL_TIMEOUT_SECONDS: Final[int] = 3600

# ---------------------------------------------------------------------------
# Feature 002: on-disk storage names and recovery boundaries
# ---------------------------------------------------------------------------

MASTERKEY_DIRECTORY_NAME: Final[str] = "masterkey"
VAULT_FILE_NAME: Final[str] = "vault.mkvault"
VAULT_PRIOR_COPY_NAME: Final[str] = "vault.mkvault.bak"
VAULT_PRE_RESTORE_NAME: Final[str] = "vault.mkvault.pre-restore"
VAULT_PRE_MIGRATION_TEMPLATE: Final[str] = "vault.mkvault.pre-migration-v{N}"
VAULT_LOCK_NAME: Final[str] = "vault.lock"
VAULT_MARKER_NAME: Final[str] = "last-seen.json"
BACKUP_DIRECTORY_NAME: Final[str] = "backups"
BACKUP_FILE_SUFFIX: Final[str] = ".mkbackup"
VAULT_TEMP_PREFIX: Final[str] = ".vault.tmp."
BACKUP_TEMP_PREFIX: Final[str] = ".mkbackup.tmp."
TEMP_SUFFIX_HEX_DIGITS: Final[int] = 16
