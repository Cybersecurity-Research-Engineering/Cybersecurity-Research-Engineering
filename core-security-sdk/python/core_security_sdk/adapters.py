"""Adapters that normalize prototype observations into shared CRE contracts."""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Iterable

from . import asset_id_for_locator, canonical_json, create_evidence, validate_asset, validate_finding

_ALLOWED_SEVERITIES = {"info", "low", "medium", "high", "critical", "unknown"}
_ALLOWED_CONFIDENCE = {"low", "medium", "high", "unknown"}


def _stable_id(prefix: str, value: str) -> str:
    return prefix + ":" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:24]


def bundle_from_observations(source_tool: str, observations: Iterable[dict[str, Any]],
                             *, observed_at: str | None = None) -> dict[str, list[dict]]:
    """Convert tool-specific observations to versioned Asset/Finding/Evidence records.

    Each observation requires locator and asset_type. Optional finding fields are
    title, category, severity, confidence, status, description and remediation.
    The original observation is hashed as evidence; callers remain responsible
    for safe redaction before passing potentially sensitive source data.
    """
    if not isinstance(source_tool, str) or not source_tool.strip() or len(source_tool) > 128:
        raise ValueError("source_tool must be non-empty text up to 128 characters")
    timestamp = observed_at or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    assets_by_id: dict[str, dict] = {}
    findings, evidence_records, evidence_payloads = [], [], []
    for index, observation in enumerate(observations):
        if not isinstance(observation, dict):
            raise ValueError(f"observation {index} must be an object")
        locator = observation.get("locator")
        asset_type = observation.get("asset_type")
        if not isinstance(locator, str) or not locator.strip() or len(locator) > 2048:
            raise ValueError(f"observation {index} requires locator")
        if not isinstance(asset_type, str) or not asset_type.strip() or len(asset_type) > 64:
            raise ValueError(f"observation {index} requires asset_type")
        asset_id = asset_id_for_locator(locator.strip())
        asset = {"schema_version": "1.0", "asset_id": asset_id,
                 "asset_type": asset_type.strip(), "locator": locator.strip(),
                 "observed_at": timestamp, "source": source_tool}
        validate_asset(asset)
        assets_by_id.setdefault(asset_id, asset)
        payload = canonical_json(observation)
        digest = hashlib.sha256(payload).hexdigest()
        evidence_id = _stable_id("evidence", source_tool + ":" + str(index) + ":" + digest)
        evidence = create_evidence(
            evidence_id=evidence_id, media_type="application/json", content=payload,
            collected_at=timestamp, collector=source_tool, source_asset_id=asset_id,
            storage_ref=f"report://evidence/{evidence_id}", redacted=False)
        evidence_records.append(evidence)
        evidence_payloads.append({"evidence_id": evidence_id, "content": payload.decode("utf-8")})
        title = observation.get("title")
        if title is None:
            continue
        severity = observation.get("severity", "unknown")
        confidence = observation.get("confidence", "unknown")
        if not isinstance(severity, str) or severity.lower() not in _ALLOWED_SEVERITIES:
            severity = "unknown"
        if not isinstance(confidence, str) or confidence.lower() not in _ALLOWED_CONFIDENCE:
            confidence = "unknown"
        category = observation.get("category", "security_observation")
        status = observation.get("status", "observed")
        description = observation.get("description", "Normalized from tool observation.")
        remediation = observation.get("remediation")
        identity = source_tool + ":" + asset_id + ":" + str(title) + ":" + digest
        finding = {"schema_version": "1.0", "finding_id": _stable_id("finding", identity),
                   "source_tool": source_tool, "asset_id": asset_id,
                   "observed_at": timestamp, "title": str(title)[:256],
                   "category": str(category)[:128], "severity": severity.lower(),
                   "confidence": confidence.lower(), "status": str(status)[:64],
                   "evidence": [evidence_id], "description": str(description)[:8192]}
        if remediation is not None:
            finding["remediation"] = str(remediation)[:4096]
        validate_finding(finding)
        findings.append(finding)
    return {"assets": list(assets_by_id.values()), "findings": findings,
            "evidence": evidence_records, "evidence_payloads": evidence_payloads}
