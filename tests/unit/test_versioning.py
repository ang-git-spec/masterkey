"""T033: algorithm and keyfile format version dispatch."""

from __future__ import annotations

import pytest

from masterkey.errors import CODE_UNSUPPORTED_ALGORITHM, CODE_UNSUPPORTED_KEYFILE_VERSION
from masterkey.errors import UnsupportedVersionError
from masterkey.versioning import (
    AlgorithmVersion,
    KeyfileFormatVersion,
    ensure_algorithm_version,
    ensure_keyfile_format_version,
    is_supported_algorithm_version,
)


def test_supported_versions_are_returned_unchanged() -> None:
    assert ensure_algorithm_version(1) == 1
    assert ensure_keyfile_format_version(1) == 1
    assert AlgorithmVersion().value == 1
    assert KeyfileFormatVersion().value == 1


def test_unsupported_algorithm_versions_are_refused() -> None:
    for value in (0, 2, -1, True, "1", None):
        with pytest.raises(UnsupportedVersionError) as caught:
            ensure_algorithm_version(value)  # type: ignore[arg-type]
        assert caught.value.code == CODE_UNSUPPORTED_ALGORITHM


def test_unsupported_keyfile_versions_are_refused() -> None:
    for value in (0, 2, -1, True, "1", None):
        with pytest.raises(UnsupportedVersionError) as caught:
            ensure_keyfile_format_version(value)  # type: ignore[arg-type]
        assert caught.value.code == CODE_UNSUPPORTED_KEYFILE_VERSION


def test_dataclasses_refuse_unsupported_values() -> None:
    with pytest.raises(UnsupportedVersionError):
        AlgorithmVersion(value=2)
    with pytest.raises(UnsupportedVersionError):
        KeyfileFormatVersion(value=2)


def test_supported_version_predicate() -> None:
    assert is_supported_algorithm_version(1)
    assert not is_supported_algorithm_version(2)
    assert not is_supported_algorithm_version(True)
