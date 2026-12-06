from __future__ import annotations

import pytest

from masterkey.errors import StorageError, UnsupportedVersionError, VaultContentError
from masterkey.vault.content import parse_content


def test_storage_error_default_message_is_generic_and_non_secret() -> None:
    err = StorageError()
    assert err.user_message == "The local data could not be stored or read safely."
    assert "keyfile" not in err.user_message.lower()


def test_parse_content_rejects_invalid_json_and_wrong_types() -> None:
    with pytest.raises(VaultContentError):
        parse_content(b"not json")
    with pytest.raises(VaultContentError):
        parse_content(b"[]")

    # missing fields
    with pytest.raises(VaultContentError):
        parse_content(b"{}")


def test_parse_content_rejects_unsupported_version() -> None:
    # minimal-ish object but wrong version
    bad = (
        b'{"content_version":2,"vault_id":"00000000000000000000000000000000",'
        b'"generation":1,"backup_counter":0,'
        b'"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z",'
        b'"profiles":[],"preferences":{}}'
    )
    with pytest.raises(UnsupportedVersionError) as exc:
        parse_content(bad)
    assert exc.value.code == "UNSUPPORTED_CONTENT_VERSION"
