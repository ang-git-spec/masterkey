"""T029: pwdgen-v1 keystream blocks and unbiased index selection."""

from __future__ import annotations

import pytest

from masterkey.constants import STREAM_PHASE_FILL, STREAM_PHASE_SHUFFLE
from masterkey.errors import InternalStreamError
from masterkey.generation.stream import KeyStream, block_words, stream_block
from tests.support import iter_vectors, load_vector


def _vector() -> dict:
    return load_vector("stream-001.json")


def test_stream_block_matches_committed_vector() -> None:
    for vector in iter_vectors("stream-"):
        inputs = vector["inputs"]
        block = stream_block(
            bytes.fromhex(inputs["k_gen_hex"]),
            bytes.fromhex(inputs["ctx_hex"]),
            inputs["phase"],
            inputs["counter"],
        )
        assert block.hex() == vector["expected"]["block_hex"]


def test_block_words_are_eight_big_endian_u32_values() -> None:
    vector = _vector()
    block = bytes.fromhex(vector["expected"]["block_hex"])
    words = block_words(block)
    assert len(words) == 8
    assert b"".join(word.to_bytes(4, "big") for word in words) == block


def test_stream_block_input_validation() -> None:
    ctx = bytes(9)
    with pytest.raises(ValueError):
        stream_block(b"short", ctx, STREAM_PHASE_FILL, 0)
    with pytest.raises(ValueError):
        stream_block(b"k" * 32, ctx, 3, 0)
    with pytest.raises(ValueError):
        stream_block(b"k" * 32, ctx, STREAM_PHASE_FILL, -1)
    with pytest.raises(ValueError):
        stream_block(b"k" * 32, ctx, STREAM_PHASE_FILL, 2**64)
    with pytest.raises(TypeError):
        stream_block(b"k" * 32, "ctx", STREAM_PHASE_FILL, 0)  # type: ignore[arg-type]


def test_block_words_requires_32_bytes() -> None:
    with pytest.raises(ValueError):
        block_words(b"\x00" * 31)


def test_stream_is_deterministic_and_phase_separated() -> None:
    first = KeyStream(b"k" * 32, b"context", STREAM_PHASE_FILL)
    second = KeyStream(b"k" * 32, b"context", STREAM_PHASE_FILL)
    shuffle = KeyStream(b"k" * 32, b"context", STREAM_PHASE_SHUFFLE)
    first_words = [first.next_word() for _ in range(9)]
    assert first_words == [second.next_word() for _ in range(9)]
    assert first_words[:8] != [shuffle.next_word() for _ in range(8)]


def test_uniform_index_uses_the_rejection_bound() -> None:
    stream = KeyStream(b"k" * 32, b"context", STREAM_PHASE_FILL)
    limit = 2**32 - (2**32 % 10)
    stream._words = (limit, 5, 0, 0, 0, 0, 0, 0)
    stream._index = 0
    stream._counter = 1
    assert stream.uniform_index(10) == 5
    assert stream.consumed == [limit, 5]


def test_uniform_index_input_validation() -> None:
    stream = KeyStream(b"k" * 32, b"context", STREAM_PHASE_FILL)
    for value in (0, -1, True, 1.5):
        with pytest.raises(ValueError):
            stream.uniform_index(value)  # type: ignore[arg-type]


def test_counter_overflow_is_rejected() -> None:
    stream = KeyStream(b"k" * 32, b"context", STREAM_PHASE_FILL)
    stream._counter = 2**64
    stream._index = 8
    with pytest.raises(InternalStreamError):
        stream.next_word()


def test_fill_and_shuffle_words_match_generation_vector() -> None:
    from masterkey.generation.generator import _generate_with_trace
    from tests.support import request_from_generation_vector, words_to_hex

    vector = load_vector("generation-001.json")
    trace = _generate_with_trace(request_from_generation_vector(vector))
    assert words_to_hex(trace.fill_words) == vector["expected"]["fill_words_hex"]
    assert words_to_hex(trace.shuffle_words) == vector["expected"]["shuffle_words_hex"]
