"""Strict UTF-8 JSON helpers for the vault and backup formats.

The approved formats reject duplicate object keys, non-finite numbers, floats,
non-object roots where an object is required, unknown fields, malformed UTF-8, and
trailing data. No schema library or additional dependency is used.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any

_HEX_LOWER_RE = re.compile(r"^[0-9a-f]+$")


class StrictJSONError(ValueError):
    """Raised when JSON input violates the strict format contract."""


def _reject_constant(value: str) -> None:
    """Reject ``NaN``, ``Infinity``, and ``-Infinity``."""
    raise StrictJSONError(f"non-finite value is not allowed: {value}")


def _reject_float(value: str) -> None:
    """Reject every JSON floating-point literal."""
    raise StrictJSONError(f"float value is not allowed: {value}")


def _object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build an object while rejecting duplicate keys."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise StrictJSONError("duplicate object key")
        result[key] = value
    return result


def parse_strict(data: bytes | str, *, max_bytes: int | None = None) -> Any:
    """Parse strict UTF-8 JSON.

    Parameters:
        data: UTF-8 bytes or text.
        max_bytes: Optional maximum encoded size, checked before decoding.

    Returns:
        The parsed JSON value.

    Raises:
        StrictJSONError: If the input is oversized, not UTF-8, contains duplicate
            keys, non-finite values, floats, or trailing data.
    """
    if isinstance(data, bytes):
        if max_bytes is not None and len(data) > max_bytes:
            raise StrictJSONError("JSON document exceeds the size limit")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise StrictJSONError("JSON document is not valid UTF-8") from exc
    elif isinstance(data, str):
        text = data
        if max_bytes is not None and len(data.encode("utf-8")) > max_bytes:
            raise StrictJSONError("JSON document exceeds the size limit")
    else:
        raise TypeError("JSON input must be bytes or str")

    try:
        return json.loads(
            text,
            object_pairs_hook=_object_without_duplicates,
            parse_constant=_reject_constant,
            parse_float=_reject_float,
        )
    except StrictJSONError:
        raise
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise StrictJSONError("JSON document is malformed") from exc


def _check_json_value(value: Any) -> None:
    """Reject values that strict JSON must not serialize."""
    if isinstance(value, float):
        raise StrictJSONError("float values are not allowed")
    if value is None or isinstance(value, (str, int, bool)):
        return
    if isinstance(value, list):
        for item in value:
            _check_json_value(item)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise StrictJSONError("object keys must be strings")
            _check_json_value(item)
        return
    raise StrictJSONError("value is not representable as strict JSON")


def serialize_strict(value: Any) -> bytes:
    """Serialize canonical compact strict JSON as UTF-8 bytes.

    Keys are sorted so equal values produce equal bytes. Floats are never emitted.
    """
    _check_json_value(value)
    try:
        text = json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        )
    except (TypeError, ValueError) as exc:  # pragma: no cover - guarded above
        raise StrictJSONError("value is not representable as strict JSON") from exc
    return text.encode("utf-8")


def require_object(value: Any, *, where: str) -> dict[str, Any]:
    """Return ``value`` as an object or raise :class:`StrictJSONError`."""
    if not isinstance(value, dict):
        raise StrictJSONError(f"{where} must be an object")
    return value


def require_exact_keys(
    value: dict[str, Any],
    required: frozenset[str] | set[str] | tuple[str, ...],
    *,
    where: str,
) -> None:
    """Require exactly the supplied field names."""
    expected = set(required)
    actual = set(value)
    if actual != expected:
        raise StrictJSONError(f"{where} has missing or unknown fields")


def require_str(value: Any, *, where: str) -> str:
    """Require a string value."""
    if not isinstance(value, str):
        raise StrictJSONError(f"{where} must be a string")
    return value


def require_int(value: Any, *, where: str, minimum: int | None = None,
                maximum: int | None = None) -> int:
    """Require a real integer (booleans excluded) within optional bounds."""
    if not isinstance(value, int) or isinstance(value, bool):
        raise StrictJSONError(f"{where} must be an integer")
    if minimum is not None and value < minimum:
        raise StrictJSONError(f"{where} is below its minimum")
    if maximum is not None and value > maximum:
        raise StrictJSONError(f"{where} is above its maximum")
    return value


def require_bool(value: Any, *, where: str) -> bool:
    """Require a boolean value."""
    if not isinstance(value, bool):
        raise StrictJSONError(f"{where} must be a boolean")
    return value


def require_list(value: Any, *, where: str) -> list[Any]:
    """Require a JSON array."""
    if not isinstance(value, list):
        raise StrictJSONError(f"{where} must be an array")
    return value


def decode_lower_hex(value: Any, *, byte_length: int, where: str) -> bytes:
    """Decode exactly ``2 * byte_length`` lowercase hexadecimal characters."""
    text = require_str(value, where=where)
    if len(text) != 2 * byte_length or _HEX_LOWER_RE.fullmatch(text) is None:
        raise StrictJSONError(f"{where} must be lowercase hexadecimal")
    return bytes.fromhex(text)


def encode_lower_hex(value: bytes) -> str:
    """Encode bytes as lowercase hexadecimal."""
    return value.hex()


def decode_standard_base64(value: Any, *, where: str) -> bytes:
    """Decode canonical standard base64 with padding.

    Re-encoding must reproduce the exact input, so missing padding, URL-safe
    characters, whitespace, and non-canonical trailing bits are rejected.
    """
    text = require_str(value, where=where)
    try:
        decoded = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise StrictJSONError(f"{where} is not standard base64") from exc
    if base64.b64encode(decoded).decode("ascii") != text:
        raise StrictJSONError(f"{where} is not canonical standard base64")
    return decoded


def encode_standard_base64(value: bytes) -> str:
    """Encode bytes as canonical standard base64 with padding."""
    return base64.b64encode(value).decode("ascii")
