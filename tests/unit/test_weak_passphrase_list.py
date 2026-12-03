"""T059: bundled weak-passphrase list format and provenance invariants."""

from __future__ import annotations

import re
import unicodedata
from pathlib import Path

from masterkey.secrets import _load_weak_passphrases

DATA_PATH = (
    Path(__file__).resolve().parents[2] / "src" / "masterkey" / "data" / "weak_passphrases.txt"
)
README_PATH = DATA_PATH.with_name("README.md")


def test_file_is_utf8_and_has_a_documented_provenance() -> None:
    text = DATA_PATH.read_bytes().decode("utf-8")
    assert text.endswith("\n")
    assert README_PATH.is_file()
    readme = README_PATH.read_text(encoding="utf-8")
    assert "provenance" in readme.lower()
    assert "GPL-3.0" in readme


def test_entries_are_nfc_case_folded_sorted_and_unique() -> None:
    entries = DATA_PATH.read_text(encoding="utf-8").splitlines()
    assert 256 <= len(entries) <= 10_000
    assert entries == sorted(entries)
    assert len(entries) == len(set(entries))
    for entry in entries:
        assert entry == entry.strip()
        assert entry == unicodedata.normalize("NFC", entry)
        assert entry == entry.casefold()
        assert not any(char.isspace() for char in entry)
        assert not any(ord(char) < 0x20 or ord(char) == 0x7F for char in entry)


def test_list_contains_no_secret_material() -> None:
    text = DATA_PATH.read_text(encoding="utf-8")
    assert "BEGIN " not in text
    assert "PRIVATE KEY" not in text
    assert not re.search(r"\b[0-9a-fA-F]{32,}\b", text)
    assert "@" not in text


def test_loader_returns_the_normalized_set() -> None:
    entries = _load_weak_passphrases()
    assert "password" in entries
    assert "qwerty" in entries
    assert "correcthorsebatterystaple" in entries
    assert len(entries) >= 256
