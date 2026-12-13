"""Small, dependency-free shared security contracts and integrity helpers.

This SDK validates records; it does not authorize network activity or grant
permission to perform tests. Callers must enforce their own policy gates.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime, timezone
from typing import Any, Iterable

__version__ = "0.1.0"
MAX_RECORD_BYTES = 1_000_000
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_SHA256 = re.compile(r"^[a-f0-9]{64}$")
_SEVERITIES = {"info", "low", "medium", "high", "critical", "unknown"}


class ContractError(ValueError):
    """Raised when an untrusted record violates a shared contract."""


def _utc_datetime(value: Any, field: str) -> datetime:
    if not isinstance(value, str):
        raise ContractError(f"{field} must be an ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ContractError(f"{field} must be a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ContractError(f"{field} must include a timezone")
    return parsed.astimezone(timezone.utc)


def asset_id_for_locator(locator: str) -> str:
    """Return a stable cross-tool asset identifier for an identical normalized locator."""
    normalized = _text(locator, "locator", 2048)
    return "asset:" + hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:24]


def _identifier(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ContractError(f"{field} must be a 1-128 character identifier")
    return value


def _reject_unknown(record: dict, allowed: set[str], field: str) -> None:
    unknown = set(record) - allowed
    if unknown:
        raise ContractError(field + " contains unsupported fields: " + ", ".join(sorted(unknown)))


def _text(value: Any, field: str, limit: int = 4096) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ContractError(f"{field} must be non-empty text of at most {limit} characters")
    return value.strip()


def _string_list(value: Any, field: str, *, nonempty: bool = False) -> list[str]:
    if not isinstance(value, list) or (nonempty and not value):
        raise ContractError(f"{field} must be {'a non-empty' if nonempty else 'a'} list")
    if any(not isinstance(item, str) or not item.strip() for item in value):
        raise ContractError(f"{field} entries must be non-empty strings")
    normalized = [item.strip() for item in value]
    if len(set(normalized)) != len(normalized):
        raise ContractError(f"{field} must not contain duplicates")
    return normalized


def canonical_json(value: Any) -> bytes:
    """Serialize JSON deterministically; reject NaN/Infinity and non-JSON values."""
    try:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ContractError("record is not valid canonical JSON data") from exc
    if len(encoded) > MAX_RECORD_BYTES:
        raise ContractError(f"record exceeds {MAX_RECORD_BYTES} bytes")
    return encoded


def _validate_json_value(value: Any) -> None:
    """Reject values Python's JSON decoder accepts but UTF-8/JCS consumers cannot use."""
    if isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ContractError("JSON contains invalid Unicode") from exc
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise ContractError("non-finite JSON number is not allowed")
    elif isinstance(value, list):
        for item in value:
            _validate_json_value(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            _validate_json_value(key)
            _validate_json_value(item)


def strict_json_loads(raw: str | bytes, *, max_bytes: int = MAX_RECORD_BYTES) -> Any:
    """Parse bounded UTF-8 JSON and reject ambiguous or non-interoperable values."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise ContractError("max_bytes must be a positive integer")
    if isinstance(raw, str):
        try:
            data = raw.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ContractError("JSON text contains invalid Unicode") from exc
    elif isinstance(raw, bytes):
        data = raw
    else:
        raise ContractError("JSON input must be text or bytes")
    if len(data) > max_bytes:
        raise ContractError(f"JSON input exceeds {max_bytes} bytes")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ContractError(f"duplicate JSON object key: {key}")
            result[key] = value
        return result

    def reject_constant(value: str) -> None:
        raise ContractError(f"non-finite JSON number is not allowed: {value}")

    try:
        parsed = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=pairs,
            parse_constant=reject_constant,
        )
        _validate_json_value(parsed)
        return parsed
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ContractError("invalid or excessively nested UTF-8 JSON document") from exc


def validate_asset(record: Any) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise ContractError("asset must be an object")
    _reject_unknown(record, {"schema_version", "asset_id", "asset_type", "locator", "observed_at", "source", "labels"}, "asset")
    required = {"schema_version", "asset_id", "asset_type", "locator", "observed_at", "source"}
    if not required.issubset(record):
        raise ContractError(f"asset missing fields: {', '.join(sorted(required - set(record)))}")
    if record["schema_version"] != "1.0":
        raise ContractError("unsupported asset schema_version")
    _identifier(record["asset_id"], "asset_id")
    _text(record["asset_type"], "asset_type", 64)
    _text(record["locator"], "locator", 2048)
    _utc_datetime(record["observed_at"], "observed_at")
    _text(record["source"], "source", 256)
    if "labels" in record:
        _string_list(record["labels"], "labels")
    canonical_json(record)
    return record


def validate_finding(record: Any) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise ContractError("finding must be an object")
    _reject_unknown(record, {"schema_version", "finding_id", "source_tool", "asset_id", "observed_at", "title", "category", "severity", "confidence", "status", "evidence", "description", "remediation"}, "finding")
    required = {"schema_version", "finding_id", "source_tool", "asset_id", "observed_at",
                "title", "category", "severity", "confidence", "status", "evidence"}
    if not required.issubset(record):
        raise ContractError(f"finding missing fields: {', '.join(sorted(required - set(record)))}")
    if record["schema_version"] != "1.0":
        raise ContractError("unsupported finding schema_version")
    for field in ("finding_id", "asset_id"):
        _identifier(record[field], field)
    for field, limit in (("source_tool", 128), ("title", 256), ("category", 128), ("status", 64)):
        _text(record[field], field, limit)
    _utc_datetime(record["observed_at"], "observed_at")
    if not isinstance(record["severity"], str) or record["severity"] not in _SEVERITIES:
        raise ContractError("severity is not a supported value")
    if not isinstance(record["confidence"], str) or record["confidence"] not in {"low", "medium", "high", "unknown"}:
        raise ContractError("confidence must be low, medium, high, or unknown")
    if not isinstance(record["evidence"], list):
        raise ContractError("evidence must be a list of evidence identifiers")
    for evidence_id in record["evidence"]:
        _identifier(evidence_id, "evidence entry")
    if "description" in record:
        _text(record["description"], "description", 8192)
    if "remediation" in record and record["remediation"] is not None:
        _text(record["remediation"], "remediation", 4096)
    canonical_json(record)
    return record


def create_evidence(*, evidence_id: str, media_type: str, content: bytes,
                    collected_at: str, collector: str, source_asset_id: str,
                    storage_ref: str, redacted: bool) -> dict[str, Any]:
    if not isinstance(content, bytes):
        raise ContractError("evidence content must be bytes")
    if len(content) > MAX_RECORD_BYTES:
        raise ContractError("evidence content exceeds size limit")
    if not isinstance(redacted, bool):
        raise ContractError("redacted must be a boolean")
    record = {
        "schema_version": "1.0", "evidence_id": _identifier(evidence_id, "evidence_id"),
        "media_type": _text(media_type, "media_type", 128),
        "sha256": hashlib.sha256(content).hexdigest(),
        "collected_at": _utc_datetime(collected_at, "collected_at").isoformat().replace("+00:00", "Z"),
        "collector": _text(collector, "collector", 128),
        "source_asset_id": _identifier(source_asset_id, "source_asset_id"),
        "storage_ref": _text(storage_ref, "storage_ref", 2048), "redacted": redacted,
        "size_bytes": len(content),
    }
    canonical_json(record)
    return validate_evidence(record)


def verify_evidence(record: Any, content: bytes) -> bool:
    if not isinstance(content, bytes):
        raise ContractError("evidence content must be bytes")
    validate_evidence(record)
    digest = record.get("sha256")
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
        raise ContractError("evidence sha256 is malformed")
    if record.get("size_bytes") != len(content):
        return False
    return hashlib.sha256(content).hexdigest() == digest


def validate_authorization_scope(record: Any, *, now: datetime | None = None) -> dict[str, Any]:
    """Validate an explicit scope document. This does not itself authorize execution."""
    if not isinstance(record, dict):
        raise ContractError("authorization scope must be an object")
    _reject_unknown(record, {"schema_version", "engagement_id", "authorized", "approval_ref", "not_before", "expires_at", "allowed_targets", "excluded_targets", "permitted_tests", "max_requests_per_second", "max_concurrency"}, "authorization scope")
    required = {"schema_version", "engagement_id", "authorized", "approval_ref", "not_before",
                "expires_at", "allowed_targets", "excluded_targets", "permitted_tests",
                "max_requests_per_second", "max_concurrency"}
    if not required.issubset(record):
        raise ContractError(f"scope missing fields: {', '.join(sorted(required - set(record)))}")
    if record["schema_version"] != "1.0":
        raise ContractError("unsupported authorization scope schema_version")
    _identifier(record["engagement_id"], "engagement_id")
    if record["authorized"] is not True:
        raise ContractError("authorization must be explicitly true")
    _text(record["approval_ref"], "approval_ref", 512)
    start = _utc_datetime(record["not_before"], "not_before")
    end = _utc_datetime(record["expires_at"], "expires_at")
    if end <= start:
        raise ContractError("scope expires_at must be later than not_before")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ContractError("now must be timezone-aware")
    current = current.astimezone(timezone.utc)
    if current < start or current >= end:
        raise ContractError("authorization scope is not currently valid")
    allowed = _string_list(record["allowed_targets"], "allowed_targets", nonempty=True)
    excluded = _string_list(record["excluded_targets"], "excluded_targets")
    _string_list(record["permitted_tests"], "permitted_tests", nonempty=True)
    for field in ("max_requests_per_second", "max_concurrency"):
        value = record[field]
        if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value > 100:
            raise ContractError(f"{field} must be an integer between 1 and 100")
    canonical_json(record)
    return record


def validate_evidence(record: Any) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise ContractError("evidence must be an object")
    _reject_unknown(record, {"schema_version", "evidence_id", "media_type", "sha256",
        "collected_at", "collector", "source_asset_id", "storage_ref", "redacted", "size_bytes"}, "evidence")
    required = {"schema_version", "evidence_id", "media_type", "sha256", "collected_at",
        "collector", "source_asset_id", "storage_ref", "redacted", "size_bytes"}
    if not required.issubset(record):
        raise ContractError("evidence missing required fields")
    if record["schema_version"] != "1.0":
        raise ContractError("unsupported evidence schema_version")
    _identifier(record["evidence_id"], "evidence_id")
    _identifier(record["source_asset_id"], "source_asset_id")
    _text(record["media_type"], "media_type", 128)
    _text(record["collector"], "collector", 128)
    _text(record["storage_ref"], "storage_ref", 2048)
    if not isinstance(record["sha256"], str) or not _SHA256.fullmatch(record["sha256"]):
        raise ContractError("evidence sha256 must be a lowercase SHA-256 digest")
    _utc_datetime(record["collected_at"], "collected_at")
    if not isinstance(record["redacted"], bool):
        raise ContractError("evidence redacted must be a boolean")
    size = record["size_bytes"]
    if isinstance(size, bool) or not isinstance(size, int) or not 0 <= size <= MAX_RECORD_BYTES:
        raise ContractError("evidence size_bytes is outside the allowed range")
    canonical_json(record)
    return record


def validate_audit_event(record: Any) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise ContractError("audit event must be an object")
    _reject_unknown(record, {"schema_version", "event_id", "actor", "action", "target",
        "occurred_at", "outcome", "previous_hash", "details", "event_hash"}, "audit event")
    required = {"schema_version", "event_id", "actor", "action", "target", "occurred_at",
        "outcome", "previous_hash", "details", "event_hash"}
    if not required.issubset(record):
        raise ContractError("audit event missing required fields")
    if record["schema_version"] != "1.0":
        raise ContractError("unsupported audit event schema_version")
    _identifier(record["event_id"], "event_id")
    for field, limit in (("actor", 256), ("action", 256), ("target", 2048), ("outcome", 128)):
        _text(record[field], field, limit)
    _utc_datetime(record["occurred_at"], "occurred_at")
    previous = record["previous_hash"]
    if previous is not None and (not isinstance(previous, str) or not _SHA256.fullmatch(previous)):
        raise ContractError("previous_hash must be null or a lowercase SHA-256 digest")
    if not isinstance(record["details"], dict):
        raise ContractError("audit details must be an object")
    event_hash = record["event_hash"]
    if not isinstance(event_hash, str) or not _SHA256.fullmatch(event_hash):
        raise ContractError("event_hash must be a lowercase SHA-256 digest")
    body = {key: value for key, value in record.items() if key != "event_hash"}
    if hashlib.sha256(canonical_json(body)).hexdigest() != event_hash:
        raise ContractError("audit event hash does not match event content")
    canonical_json(record)
    return record


def create_audit_event(*, event_id: str, actor: str, action: str, target: str,
                       occurred_at: str, outcome: str, previous_hash: str | None = None,
                       details: dict[str, Any] | None = None) -> dict[str, Any]:
    if previous_hash is not None and (not isinstance(previous_hash, str) or not _SHA256.fullmatch(previous_hash)):
        raise ContractError("previous_hash must be a lowercase SHA-256 digest")
    if details is not None and not isinstance(details, dict):
        raise ContractError("audit details must be an object")
    body = {
        "schema_version": "1.0", "event_id": _identifier(event_id, "event_id"),
        "actor": _text(actor, "actor", 256), "action": _text(action, "action", 256),
        "target": _text(target, "target", 2048),
        "occurred_at": _utc_datetime(occurred_at, "occurred_at").isoformat().replace("+00:00", "Z"),
        "outcome": _text(outcome, "outcome", 128), "previous_hash": previous_hash,
        "details": details or {},
    }
    body["event_hash"] = hashlib.sha256(canonical_json(body)).hexdigest()
    return validate_audit_event(body)


def verify_audit_chain(events: Iterable[dict[str, Any]]) -> bool:
    previous: str | None = None
    for event in events:
        try:
            validate_audit_event(event)
        except ContractError:
            return False
        if event.get("previous_hash") != previous:
            return False
        supplied_hash = event.get("event_hash")
        body = {key: value for key, value in event.items() if key != "event_hash"}
        if not isinstance(supplied_hash, str) or hashlib.sha256(canonical_json(body)).hexdigest() != supplied_hash:
            return False
        previous = supplied_hash
    return True
