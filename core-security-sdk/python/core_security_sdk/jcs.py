"""Versioned RFC 8785 canonicalization API for CRE audit interoperability.

The legacy audit-chain implementation remains unchanged. This module is an
explicit opt-in API and requires the pinned optional `jcs` dependency.
"""
from __future__ import annotations

import hashlib
import json
import math
from typing import Any

from . import ContractError, MAX_RECORD_BYTES

CANONICALIZATION_ID = "RFC8785"
MAX_SAFE_INTEGER = (2**53) - 1


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ContractError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _parse_integer(token: str) -> int:
    value = int(token)
    if abs(value) > MAX_SAFE_INTEGER:
        raise ContractError("integer is outside the I-JSON safe integer range")
    return value


def _reject_constant(token: str) -> None:
    raise ContractError(f"non-JSON numeric constant: {token}")


def _validate_jcs_value(value: Any) -> None:
    if isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ContractError("JCS input contains invalid Unicode") from exc
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise ContractError("JCS input contains a non-finite number")
    elif isinstance(value, list):
        for item in value:
            _validate_jcs_value(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            _validate_jcs_value(key)
            _validate_jcs_value(item)


def strict_jcs_loads(raw: str | bytes, *, max_bytes: int = MAX_RECORD_BYTES) -> Any:
    """Parse bounded UTF-8 JSON under the JCS/I-JSON input constraints."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise ContractError("max_bytes must be a positive integer")
    if isinstance(raw, str):
        try:
            encoded = raw.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ContractError("JCS input contains invalid Unicode") from exc
    elif isinstance(raw, bytes):
        encoded = raw
    else:
        raise ContractError("JCS input must be text or bytes")
    if len(encoded) > max_bytes:
        raise ContractError(f"JCS input exceeds {max_bytes} bytes")
    try:
        parsed = json.loads(
            encoded.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_int=_parse_integer,
            parse_float=float,
            parse_constant=_reject_constant,
        )
        _validate_jcs_value(parsed)
        return parsed
    except ContractError:
        raise
    except (UnicodeError, json.JSONDecodeError, RecursionError, OverflowError) as exc:
        raise ContractError("invalid or non-interoperable JCS JSON document") from exc


def canonicalize_jcs(raw: str | bytes, *, max_bytes: int = MAX_RECORD_BYTES) -> bytes:
    """Return RFC 8785 canonical UTF-8 bytes without changing legacy audit hashes."""
    value = strict_jcs_loads(raw, max_bytes=max_bytes)
    try:
        import jcs
    except ImportError as exc:
        raise ContractError(
            "RFC 8785 support requires the optional dependency jcs==0.3.0"
        ) from exc
    try:
        canonical = jcs.canonicalize(value)
    except (TypeError, ValueError, OverflowError, RecursionError) as exc:
        raise ContractError("value cannot be represented by RFC 8785") from exc
    if not isinstance(canonical, bytes):
        raise ContractError("JCS implementation returned an unexpected output type")
    if len(canonical) > max_bytes:
        raise ContractError(f"canonical JCS output exceeds {max_bytes} bytes")
    return canonical


def sha256_jcs(raw: str | bytes, *, max_bytes: int = MAX_RECORD_BYTES) -> str:
    """Hash the exact RFC 8785 canonical UTF-8 bytes using SHA-256."""
    return hashlib.sha256(canonicalize_jcs(raw, max_bytes=max_bytes)).hexdigest()
