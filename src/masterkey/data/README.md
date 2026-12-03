# Bundled Weak-Passphrase List

**File**: `weak_passphrases.txt`
**Format**: UTF-8, one entry per line, NFC-normalized, case-folded lowercase
**Entry count**: 550 (the approved range is 256–10,000)
**Source date**: 2026-12-03
**Owner**: MasterKey project owner

## Purpose

The list supports the non-blocking `COMMON_PHRASE` weakness heuristic described in
research decision R-16 and FR-001/SC-014. A match produces a warning only. It never
rejects a passphrase, blocks keyfile creation, or changes the passphrase used for key
derivation.

## Provenance and method

The entries are a curated selection of widely published, generic weak-password and
common-phrase examples (for example `password`, `qwerty`, `letmein`, `correcthorsebatterystaple`).
They were assembled by hand from general knowledge of commonly used weak passwords and
common phrases. No entry was obtained from a breach corpus, a network service, or any
real user account. Numeric suffixes were added only for well-known base words.

The list was normalized with `unicodedata.normalize("NFC", entry.casefold())`, deduplicated,
sorted by Unicode code point, and written with a trailing newline. No personal data,
credentials, key material, or generated passwords are present.

## License

The list is distributed under the same license as MasterKey, GPL-3.0-only. It contains
only short, generic strings that are not copyrightable as a compilation of facts.

## Maintenance

- The file is bundled with the application, loaded locally, and never fetched over a
  network.
- Entries MUST remain NFC, case-folded, lowercase, unique, and sorted.
- Changes are versioned with the release. Removing an entry is a behavioral change to the
  advisory warning and must be recorded in `CHANGELOG.md`.
- `tests/unit/test_weak_passphrase_list.py` enforces the format and the 256–10,000 bound.
