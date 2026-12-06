"""``pwdgen-v1`` HMAC-SHA-256 keystream and unbiased index selection.

For phase ``0x01`` (fill) or ``0x02`` (shuffle) and counter ``i``::

    block(phase, i) = HMAC-SHA-256(
        K_gen,
        "MasterKey/v1/password-stream" || phase || ctx || u64be(i)
    )

Each 32-byte block is consumed as eight ``u32be`` words. Indices are selected with the
documented rejection bound ``limit = 2**32 - (2**32 mod n)``; ``x % n`` without the bound
is prohibited because it introduces modulo bias.
"""

from __future__ import annotations

import struct

from masterkey.constants import (
    KEY_MATERIAL_SIZE,
    LABEL_PASSWORD_STREAM,
    STREAM_BLOCK_SIZE,
    STREAM_PHASE_FILL,
    STREAM_PHASE_SHUFFLE,
    STREAM_WORD_SIZE,
    STREAM_WORDS_PER_BLOCK,
    UINT32_SPACE,
)
from masterkey.crypto.hmac import hmac_sha256
from masterkey.errors import InternalStreamError

_MAX_REJECTION_DRAWS = 1_000_000


def stream_block(k_gen: bytes, ctx: bytes, phase: int, counter: int) -> bytes:
    """Return one 32-byte ``pwdgen-v1`` keystream block.

    Parameters:
        k_gen: 32-byte generation subkey.
        ctx: Encoded generation context.
        phase: ``0x01`` for fill or ``0x02`` for shuffle.
        counter: Non-negative 64-bit block counter.

    Returns:
        The 32-byte HMAC-SHA-256 block.

    Raises:
        ValueError: If the key, phase, or counter is invalid.
    """
    if not isinstance(k_gen, bytes) or len(k_gen) != KEY_MATERIAL_SIZE:
        raise ValueError("k_gen must be exactly 32 bytes")
    if not isinstance(ctx, bytes):
        raise TypeError("ctx must be bytes")
    if phase not in (STREAM_PHASE_FILL, STREAM_PHASE_SHUFFLE):
        raise ValueError("phase must be 0x01 or 0x02")
    if not isinstance(counter, int) or isinstance(counter, bool) or not (0 <= counter < 2**64):
        raise ValueError("counter must be a 64-bit unsigned integer")
    message = LABEL_PASSWORD_STREAM + bytes((phase,)) + ctx + struct.pack(">Q", counter)
    return hmac_sha256(k_gen, message)


def block_words(block: bytes) -> tuple[int, ...]:
    """Split a 32-byte block into eight big-endian 32-bit words.

    Parameters:
        block: Exactly 32 bytes.

    Returns:
        Eight unsigned integers in stream order.

    Raises:
        ValueError: If ``block`` is not 32 bytes.
    """
    if not isinstance(block, bytes) or len(block) != STREAM_BLOCK_SIZE:
        raise ValueError("block must be exactly 32 bytes")
    return tuple(
        struct.unpack_from(">I", block, index * STREAM_WORD_SIZE)[0]
        for index in range(STREAM_WORDS_PER_BLOCK)
    )


class KeyStream:
    """Lazy, deterministic word stream for one phase.

    Parameters:
        k_gen: 32-byte generation subkey.
        ctx: Encoded generation context.
        phase: ``0x01`` for fill or ``0x02`` for shuffle.
    """

    def __init__(self, k_gen: bytes, ctx: bytes, phase: int) -> None:
        """Initialize the stream for one generation phase.

        Parameters:
            k_gen: 32-byte generation subkey.
            ctx: Encoded generation context.
            phase: ``0x01`` for fill or ``0x02`` for shuffle.
        """
        self._k_gen = k_gen
        self._ctx = ctx
        self._phase = phase
        self._counter = 0
        self._words: tuple[int, ...] = ()
        self._index = STREAM_WORDS_PER_BLOCK
        self.consumed: list[int] = []

    def next_word(self) -> int:
        """Return the next 32-bit stream word.

        Returns:
            The next unsigned 32-bit word.

        Raises:
            InternalStreamError: If the counter would exceed the 64-bit space.
        """
        if self._index >= STREAM_WORDS_PER_BLOCK:
            if self._counter >= 2**64:
                raise InternalStreamError()
            self._words = block_words(
                stream_block(self._k_gen, self._ctx, self._phase, self._counter)
            )
            self._counter += 1
            self._index = 0
        value = self._words[self._index]
        self._index += 1
        self.consumed.append(value)
        return value

    def uniform_index(self, n: int) -> int:
        """Return an unbiased index in ``[0, n)``.

        Parameters:
            n: Set size; must be a positive integer.

        Returns:
            A uniformly selected index with no modulo bias.

        Raises:
            ValueError: If ``n`` is not a positive integer.
            InternalStreamError: If the rejection loop exceeds the sanity bound.
        """
        if not isinstance(n, int) or isinstance(n, bool) or n < 1:
            raise ValueError("n must be a positive integer")
        limit = UINT32_SPACE - (UINT32_SPACE % n)
        for _ in range(_MAX_REJECTION_DRAWS):
            value = self.next_word()
            if value < limit:
                return value % n
        raise InternalStreamError()
