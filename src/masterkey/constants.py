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
