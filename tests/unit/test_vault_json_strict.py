"""T011: strict JSON parsing, serialization, and field helpers."""

from __future__ import annotations

import pytest

from masterkey.vault import json_strict


def test_duplicate_keys_are_rejected_at_any_level() -> None:
    with pytest.raises(json_strict.StrictJSONError):
        json_strict.parse_strict(b'{"a":1,"a":2}')
    with pytest.raises(json_strict.StrictJSONError):
        json_strict.parse_strict(b'{"outer":{"a":1,"a":2}}')


def test_non_finite_and_float_values_are_rejected() -> None:
    for document in (b"NaN", b"Infinity", b"-Infinity", b'{"a":1.5}', b"[1e3]"):
        with pytest.raises(json_strict.StrictJSONError):
            json_strict.parse_strict(document)


def test_invalid_utf8_trailing_data_and_malformed_json_are_rejected() -> None:
    for document in (
        b"\xff\xfe",
        b'{"a":1} trailing',
        b'{"a":1',
        b"{'a':1}",
        b"",
    ):
        with pytest.raises(json_strict.StrictJSONError):
            json_strict.parse_strict(document)


def test_size_limit_is_checked_before_decoding() -> None:
    with pytest.raises(json_strict.StrictJSONError):
        json_strict.parse_strict(b'{"a":"12345"}', max_bytes=8)
    with pytest.raises(json_strict.StrictJSONError):
        json_strict.parse_strict('{"a":"12345"}', max_bytes=8)
    with pytest.raises(TypeError):
        json_strict.parse_strict(123)  # type: ignore[arg-type]


def test_object_and_exact_key_helpers() -> None:
    assert json_strict.require_object({"a": 1}, where="value") == {"a": 1}
    with pytest.raises(json_strict.StrictJSONError):
        json_strict.require_object([], where="value")
    json_strict.require_exact_keys({"a": 1, "b": 2}, ("a", "b"), where="value")
    with pytest.raises(json_strict.StrictJSONError):
        json_strict.require_exact_keys({"a": 1}, ("a", "b"), where="value")
    with pytest.raises(json_strict.StrictJSONError):
        json_strict.require_exact_keys({"a": 1, "c": 2}, ("a",), where="value")


def test_integer_helper_rejects_booleans_and_out_of_range_values() -> None:
    assert json_strict.require_int(0, where="value", minimum=0) == 0
    with pytest.raises(json_strict.StrictJSONError):
        json_strict.require_int(True, where="value")
    with pytest.raises(json_strict.StrictJSONError):
        json_strict.require_int(1.0, where="value")
    with pytest.raises(json_strict.StrictJSONError):
        json_strict.require_int(-1, where="value", minimum=0)
    with pytest.raises(json_strict.StrictJSONError):
        json_strict.require_int(11, where="value", maximum=10)


def test_scalar_and_list_helpers() -> None:
    assert json_strict.require_str("x", where="value") == "x"
    with pytest.raises(json_strict.StrictJSONError):
        json_strict.require_str(1, where="value")
    assert json_strict.require_bool(True, where="value") is True
    with pytest.raises(json_strict.StrictJSONError):
        json_strict.require_bool(1, where="value")
    assert json_strict.require_list([], where="value") == []
    with pytest.raises(json_strict.StrictJSONError):
        json_strict.require_list({}, where="value")


def test_hex_and_base64_syntax_is_canonical() -> None:
    assert json_strict.decode_lower_hex("00ff", byte_length=2, where="id") == b"\x00\xff"
    assert json_strict.encode_lower_hex(b"\x00\xff") == "00ff"
    with pytest.raises(json_strict.StrictJSONError):
        json_strict.decode_lower_hex("00FF", byte_length=2, where="id")
    with pytest.raises(json_strict.StrictJSONError):
        json_strict.decode_lower_hex("00f", byte_length=2, where="id")
    assert json_strict.decode_standard_base64("AA==", where="data") == b"\x00"
    assert json_strict.encode_standard_base64(b"\x00") == "AA=="
    for value in ("AA", "AA=", "_-=="):
        with pytest.raises(json_strict.StrictJSONError):
            json_strict.decode_standard_base64(value, where="data")


def test_serialization_is_sorted_compact_and_rejects_floats() -> None:
    encoded = json_strict.serialize_strict({"b": [1, True, None], "a": "é"})
    assert encoded == '{"a":"é","b":[1,true,null]}'.encode()
    with pytest.raises(json_strict.StrictJSONError):
        json_strict.serialize_strict({"a": 1.5})
    with pytest.raises(json_strict.StrictJSONError):
        json_strict.serialize_strict({1: "non-string key"})
    with pytest.raises(json_strict.StrictJSONError):
        json_strict.serialize_strict(object())


def test_parsed_non_object_roots_are_rejected_by_object_helpers_only() -> None:
    assert json_strict.parse_strict(b"[1,2]") == [1, 2]
    with pytest.raises(json_strict.StrictJSONError):
        json_strict.require_object(json_strict.parse_strict(b"[1,2]"), where="root")
