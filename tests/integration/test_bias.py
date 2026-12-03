"""T045: SC-011 chi-square bias gate over the pwdgen-v1 stream."""

from __future__ import annotations

import hashlib

import pytest

from masterkey.constants import DIGITS_SET, LOWERCASE_SET, SYMBOLS_SET, UPPERCASE_SET
from masterkey.generation.stream import KeyStream
from masterkey.policy.model import PasswordPolicy
from masterkey.policy.validation import union_allowed_set
from tests.support import load_vector

pytestmark = pytest.mark.slow

SAMPLE_SIZE = 1_000_000


def _draw_counts(characters: str, label: str) -> dict[str, int]:
    stream = KeyStream(
        hashlib.sha256(label.encode("utf-8")).digest(),
        b"sc-011-bias-gate:" + label.encode("utf-8"),
        0x01,
    )
    counts = {character: 0 for character in characters}
    for _ in range(SAMPLE_SIZE):
        counts[characters[stream.uniform_index(len(characters))]] += 1
    return counts


def _chi_square(counts: dict[str, int]) -> float:
    expected = SAMPLE_SIZE / len(counts)
    return sum((observed - expected) ** 2 / expected for observed in counts.values())


def test_chi_square_gate_for_all_five_sets() -> None:
    statistics = load_vector("statistics.json")
    union = "".join(union_allowed_set(PasswordPolicy.default()))
    sets = {
        "upper": UPPERCASE_SET,
        "lower": LOWERCASE_SET,
        "digits": DIGITS_SET,
        "symbols": SYMBOLS_SET,
        "union": union,
    }
    assert set(sets) == set(statistics["sets"])
    for name, characters in sets.items():
        expected_size = statistics["sets"][name]["categories"]
        assert len(characters) == expected_size
        statistic = _chi_square(_draw_counts(characters, name))
        critical = statistics["sets"][name]["critical_value"]
        assert statistic <= critical, (name, statistic, critical)


def test_committed_statistics_metadata_matches_sc_011() -> None:
    statistics = load_vector("statistics.json")
    assert statistics["sample_size"] == SAMPLE_SIZE
    assert statistics["family_alpha"] == 0.001
    assert abs(statistics["per_set_alpha"] - 0.0002) < 1e-12
    assert statistics["correction"] == "bonferroni"
    assert len(statistics["sets"]) == 5
    for entry in statistics["sets"].values():
        assert entry["degrees_of_freedom"] == entry["categories"] - 1
        assert entry["critical_value"] > entry["degrees_of_freedom"]
