"""Shared, pytest-compatible helpers for the MasterKey test suite.

Only the standard library and the public/internal MasterKey API are used here. The
helpers deliberately avoid pytest fixtures so that individual test modules stay readable
and can also be exercised by a minimal local runner when pytest is unavailable.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import unicodedata
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
VECTOR_DIR = REPO_ROOT / "tests" / "vectors" / "v1"
TOOLS_DIR = REPO_ROOT / "tests" / "vectors" / "tools"

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))


def load_vector(name: str) -> dict[str, Any]:
    """Return one parsed vector file by filename."""
    return json.loads((VECTOR_DIR / name).read_text(encoding="utf-8"))


def iter_vectors(prefix: str) -> list[dict[str, Any]]:
    """Return every vector whose filename starts with ``prefix``, sorted by name.

    The manifest and statistics artifacts are not vectors and are always excluded.
    """
    excluded = {"manifest.json", "statistics.json"}
    return [
        json.loads(path.read_text(encoding="utf-8"))
        for path in sorted(VECTOR_DIR.glob(f"{prefix}*.json"))
        if path.name not in excluded
    ]


def require_unicode_15() -> None:
    """Skip when the runtime Unicode tables are not the approved 15.0.0."""
    if unicodedata.unidata_version != "15.0.0":
        pytest.skip(
            "idnorm-v1 is pinned to Unicode 15.0.0; "
            f"runtime has {unicodedata.unidata_version}"
        )


def require_argon2() -> None:
    """Skip when the approved ``argon2-cffi`` runtime dependency is unavailable."""
    if importlib.util.find_spec("argon2") is None:
        pytest.skip("argon2-cffi is not installed in this environment")


def policy_from_dict(data: dict[str, Any]):
    """Build a :class:`PasswordPolicy` from a vector policy dictionary."""
    from masterkey.policy.model import PasswordPolicy

    categories = data["categories"]
    minimums = data["minimums"]
    return PasswordPolicy(
        length=data["length"],
        upper="upper" in categories,
        lower="lower" in categories,
        digits="digits" in categories,
        symbols="symbols" in categories,
        min_upper=minimums["upper"],
        min_lower=minimums["lower"],
        min_digits=minimums["digits"],
        min_symbols=minimums["symbols"],
        excluded=tuple(data.get("excluded", [])),
        symbol_set_id=data.get("symbol_set_id", 1),
    )


def request_from_generation_vector(vector: dict[str, Any]):
    """Build a :class:`GenerationRequest` from a committed generation vector."""
    from masterkey.generation.context import GenerationRequest

    inputs = vector["inputs"]
    return GenerationRequest(
        k_gen=bytes.fromhex(inputs["k_gen_hex"]),
        algorithm_version=1,
        service_canonical=bytes.fromhex(inputs["canonical_service_hex"]),
        account_canonical=bytes.fromhex(inputs["canonical_account_hex"]),
        policy_canonical=bytes.fromhex(vector["expected"]["policy_canonical_hex"]),
    )


def words_to_hex(words: tuple[int, ...]) -> str:
    """Serialize stream words as big-endian hex for vector comparison."""
    import struct

    return b"".join(struct.pack(">I", word) for word in words).hex()
