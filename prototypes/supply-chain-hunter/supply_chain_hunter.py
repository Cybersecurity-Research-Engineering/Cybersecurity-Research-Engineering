#!/usr/bin/env python3
"""Offline SBOM integrity and supply-chain risk analyzer.

Supports CycloneDX JSON 1.4-1.6 and SPDX JSON 2.3. Never downloads packages,
contacts registries, executes build scripts, or modifies the host.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core_security_sdk import (
    asset_id_for_locator, canonical_json, create_evidence, strict_json_loads, validate_asset,
    validate_finding,
)

MAX_SBOM_BYTES = 20_000_000
MAX_ADVISORY_BYTES = 10_000_000
TOOL_NAME = "SupplyChainHunter"
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
PURL_RE = re.compile(r"^pkg:[a-zA-Z0-9.+-]+/[^\s?#]+(?:\?[^\s#]*)?(?:#[^\s]*)?$")


def load_json(path: str, limit: int) -> Any:
    raw = Path(path).read_bytes()
    if len(raw) > limit:
        raise ValueError(f"{path}: input exceeds {limit} byte limit")
    return strict_json_loads(raw, max_bytes=limit)


def _nonempty(value: Any, field: str, limit: int = 4096) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f"{field} must be non-empty text (max {limit} characters)")
    return value.strip()


def _normalize_cyclonedx(doc: dict) -> tuple[list[dict], list[dict], list[str]]:
    version = doc.get("specVersion")
    if version not in {"1.4", "1.5", "1.6"}:
        raise ValueError("CycloneDX JSON specVersion must be 1.4, 1.5 or 1.6")
    raw_components = doc.get("components", [])
    if not isinstance(raw_components, list):
        raise ValueError("CycloneDX components must be an array")
    metadata = doc.get("metadata", {})
    if metadata is not None and not isinstance(metadata, dict):
        raise ValueError("CycloneDX metadata must be an object")
    flattened = []
    root_component = metadata.get("component") if metadata else None
    if root_component is not None:
        if not isinstance(root_component, dict):
            raise ValueError("CycloneDX metadata.component must be an object")
        flattened.append(root_component)
    stack = list(reversed(raw_components))
    while stack:
        item = stack.pop()
        if not isinstance(item, dict):
            raise ValueError("CycloneDX component entries must be objects")
        flattened.append(item)
        nested = item.get("components", [])
        if not isinstance(nested, list):
            raise ValueError("nested CycloneDX components must be an array")
        stack.extend(reversed(nested))
        if len(flattened) > 100000:
            raise ValueError("SBOM component count exceeds 100000")
    components = []
    for index, item in enumerate(flattened):
        if not isinstance(item, dict):
            raise ValueError(f"CycloneDX component {index} must be an object")
        name = _nonempty(item.get("name"), f"components[{index}].name", 1024)
        version_value = item.get("version", "unknown")
        if not isinstance(version_value, str) or len(version_value) > 512:
            raise ValueError(f"components[{index}].version must be a string")
        purl = item.get("purl")
        if purl is not None:
            purl = _nonempty(purl, f"components[{index}].purl", 2048)
            if not PURL_RE.fullmatch(purl):
                raise ValueError(f"components[{index}].purl is malformed")
        hashes = item.get("hashes", [])
        if not isinstance(hashes, list):
            raise ValueError(f"components[{index}].hashes must be an array")
        normalized_hashes = []
        for hindex, entry in enumerate(hashes):
            if not isinstance(entry, dict) or not isinstance(entry.get("alg"), str) or not isinstance(entry.get("content"), str):
                raise ValueError(f"components[{index}].hashes[{hindex}] is malformed")
            alg, content = entry["alg"].upper(), entry["content"].lower()
            if alg in {"SHA-256", "SHA-384", "SHA-512"}:
                expected = {"SHA-256": 64, "SHA-384": 96, "SHA-512": 128}[alg]
                if not re.fullmatch(rf"[a-f0-9]{{{expected}}}", content):
                    raise ValueError(f"components[{index}] has malformed {alg} hash")
            normalized_hashes.append({"alg": alg, "content": content})
        licenses = item.get("licenses", [])
        if not isinstance(licenses, list):
            raise ValueError(f"components[{index}].licenses must be an array")
        normalized_licenses = []
        for license_item in licenses:
            if not isinstance(license_item, dict):
                raise ValueError(f"components[{index}] license entry must be an object")
            lic = license_item.get("license", {})
            if not isinstance(lic, dict):
                raise ValueError(f"components[{index}] license must be an object")
            value = lic.get("id") or lic.get("name") or license_item.get("expression")
            if value is not None:
                normalized_licenses.append(_nonempty(value, "license identifier", 512))
        ref = item.get("bom-ref", purl or f"{name}@{version_value}#{index}")
        ref = _nonempty(ref, f"components[{index}].bom-ref", 2048)
        components.append({"name": name, "version": version_value or "unknown",
                           "purl": purl, "bom_ref": ref, "hashes": normalized_hashes,
                           "licenses": sorted(set(normalized_licenses)),
                           "ecosystem": (purl.split(":", 1)[1].split("/", 1)[0] if purl else "unknown"),
                           "source_index": index})
    dependencies = doc.get("dependencies", [])
    if not isinstance(dependencies, list):
        raise ValueError("CycloneDX dependencies must be an array")
    edges = []
    for index, dependency in enumerate(dependencies):
        if not isinstance(dependency, dict) or not isinstance(dependency.get("ref"), str):
            raise ValueError(f"dependencies[{index}] must contain ref")
        depends_on = dependency.get("dependsOn", [])
        if not isinstance(depends_on, list) or any(not isinstance(x, str) for x in depends_on):
            raise ValueError(f"dependencies[{index}].dependsOn must be an array of strings")
        edges.extend({"from": dependency["ref"], "to": target} for target in depends_on)
    return components, edges, ["CycloneDX " + version]


def _normalize_spdx(doc: dict) -> tuple[list[dict], list[dict], list[str]]:
    version = doc.get("spdxVersion")
    if version != "SPDX-2.3":
        raise ValueError("only SPDX-2.3 JSON documents are supported")
    raw_packages = doc.get("packages", [])
    if not isinstance(raw_packages, list):
        raise ValueError("SPDX packages must be an array")
    components = []
    for index, item in enumerate(raw_packages):
        if not isinstance(item, dict):
            raise ValueError(f"SPDX package {index} must be an object")
        name = _nonempty(item.get("name"), f"packages[{index}].name", 1024)
        version_value = item.get("versionInfo", "unknown")
        if not isinstance(version_value, str) or len(version_value) > 512:
            raise ValueError(f"packages[{index}].versionInfo must be a string")
        external = item.get("externalRefs", [])
        if not isinstance(external, list):
            raise ValueError(f"packages[{index}].externalRefs must be an array")
        purl = None
        for ref in external:
            if not isinstance(ref, dict):
                raise ValueError("SPDX externalRefs entries must be objects")
            if ref.get("referenceType") == "purl":
                purl = _nonempty(ref.get("referenceLocator"), "SPDX purl", 2048)
                if not PURL_RE.fullmatch(purl):
                    raise ValueError(f"SPDX package {index} has malformed purl")
        checksums = item.get("checksums", [])
        if not isinstance(checksums, list):
            raise ValueError(f"SPDX package {index} checksums must be an array")
        hashes = []
        for checksum in checksums:
            if not isinstance(checksum, dict):
                raise ValueError("SPDX checksum entries must be objects")
            alg = str(checksum.get("algorithm", "")).upper()
            content = str(checksum.get("checksumValue", "")).lower()
            if alg in {"SHA256", "SHA-256", "SHA384", "SHA512"}:
                normalized_alg = alg.replace("SHA", "SHA-")
                expected = {"SHA-256": 64, "SHA-384": 96, "SHA-512": 128}[normalized_alg]
                if not re.fullmatch(rf"[a-f0-9]{{{expected}}}", content):
                    raise ValueError(f"SPDX package {index} has malformed {normalized_alg} checksum")
                hashes.append({"alg": normalized_alg, "content": content})
        license_value = item.get("licenseConcluded") or item.get("licenseDeclared")
        licenses = [] if license_value in (None, "NOASSERTION", "NONE") else [_nonempty(license_value, "SPDX license", 512)]
        ref = _nonempty(item.get("SPDXID"), f"packages[{index}].SPDXID", 2048)
        components.append({"name": name, "version": version_value or "unknown",
                           "purl": purl, "bom_ref": ref, "hashes": hashes,
                           "licenses": licenses,
                           "ecosystem": (purl.split("/", 1)[0][4:] if purl else "unknown"),
                           "source_index": index})
    relationships = doc.get("relationships", [])
    if not isinstance(relationships, list):
        raise ValueError("SPDX relationships must be an array")
    edges = []
    for index, relationship in enumerate(relationships):
        if not isinstance(relationship, dict):
            raise ValueError(f"SPDX relationship {index} must be an object")
        if relationship.get("relationshipType") in {"DEPENDS_ON", "DEPENDENCY_OF"}:
            left = relationship.get("spdxElementId")
            right = relationship.get("relatedSpdxElement")
            if isinstance(left, str) and isinstance(right, str):
                edges.append({"from": left, "to": right})
    return components, edges, ["SPDX 2.3"]


def normalize_sbom(doc: Any) -> tuple[list[dict], list[dict], list[str]]:
    if not isinstance(doc, dict):
        raise ValueError("SBOM document must be a JSON object")
    if "bomFormat" in doc:
        if doc["bomFormat"] != "CycloneDX":
            raise ValueError("unsupported bomFormat")
        return _normalize_cyclonedx(doc)
    if "spdxVersion" in doc:
        return _normalize_spdx(doc)
    raise ValueError("unrecognized SBOM; expected CycloneDX or SPDX JSON")


def validate_advisories(doc: Any) -> list[dict]:
    if not isinstance(doc, dict) or not isinstance(doc.get("advisories"), list):
        raise ValueError("advisory feed must be an object with an advisories array")
    result = []
    seen = set()
    for index, item in enumerate(doc["advisories"]):
        if not isinstance(item, dict):
            raise ValueError(f"advisories[{index}] must be an object")
        advisory_id = _nonempty(item.get("id"), f"advisories[{index}].id", 256)
        purl = _nonempty(item.get("purl"), f"advisories[{index}].purl", 2048)
        if not PURL_RE.fullmatch(purl):
            raise ValueError(f"advisories[{index}].purl is malformed")
        versions = item.get("affected_versions")
        if not isinstance(versions, list) or any(not isinstance(v, str) or not v for v in versions):
            raise ValueError(f"advisories[{index}].affected_versions must be an array of non-empty strings")
        severity = item.get("severity", "unknown")
        if not isinstance(severity, str) or severity.lower() not in {*SEVERITY_ORDER, "unknown"}:
            raise ValueError(f"advisories[{index}].severity is invalid")
        key = (advisory_id, purl)
        if key in seen:
            raise ValueError(f"duplicate advisory id and purl at index {index}")
        seen.add(key)
        result.append({**item, "id": advisory_id, "purl": purl,
                       "affected_versions": sorted(set(versions)),
                       "severity": severity.lower()})
    return result


def analyze(doc: Any, advisories_doc: Any = None, *, now: datetime | None = None) -> dict:
    components, edges, formats = normalize_sbom(doc)
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    observed_at = current.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    refs = [component["bom_ref"] for component in components]
    if len(refs) != len(set(refs)):
        raise ValueError("SBOM contains duplicate component identifiers")
    known_refs = set(refs)
    for edge in edges:
        if edge["from"] not in known_refs or edge["to"] not in known_refs:
            raise ValueError("dependency relationship references an unknown component")
    advisories = validate_advisories(advisories_doc) if advisories_doc is not None else []
    assets, findings, evidence_records, evidence_payloads, components_out = [], [], [], [], []
    for index, component in enumerate(components):
        locator = component["purl"] or f'{component["ecosystem"]}:{component["name"]}@{component["version"]}'
        asset_id = asset_id_for_locator(locator)
        asset = {"schema_version": "1.0", "asset_id": asset_id,
                 "asset_type": "software_component",
                 "locator": locator,
                 "observed_at": observed_at, "source": TOOL_NAME,
                 "labels": [component["ecosystem"]]}
        validate_asset(asset)
        assets.append(asset)
        component_output = {**component, "asset_id": asset_id}
        components_out.append(component_output)
        content = canonical_json(component_output)
        evidence_id = "evidence:sbom:" + hashlib.sha256((asset_id + hashlib.sha256(content).hexdigest()).encode()).hexdigest()[:20]
        evidence = create_evidence(
            evidence_id=evidence_id, media_type="application/json", content=content,
            collected_at=observed_at, collector=TOOL_NAME, source_asset_id=asset_id,
            storage_ref=f"report://components/{index}", redacted=False)
        evidence_records.append(evidence)
        evidence_payloads.append({"evidence_id": evidence_id, "content": content.decode("utf-8")})

        def add_finding(suffix: str, title: str, category: str, severity: str,
                        confidence: str, description: str, remediation: str) -> None:
            finding_id = "finding:sch:" + hashlib.sha256((asset_id + suffix).encode()).hexdigest()[:24]
            finding = {"schema_version": "1.0", "finding_id": finding_id,
                       "source_tool": TOOL_NAME, "asset_id": asset_id,
                       "observed_at": observed_at, "title": title,
                       "category": category, "severity": severity,
                       "confidence": confidence, "status": "observed",
                       "evidence": [evidence_id], "description": description,
                       "remediation": remediation}
            validate_finding(finding)
            findings.append(finding)

        if not component["purl"]:
            add_finding("no-purl", "Component has no package URL", "sbom_completeness",
                        "medium", "high", "A stable package URL is absent; cross-tool package identity is weaker.",
                        "Add a valid Package URL (purl) using the correct package type, namespace and version.")
        if not any(item["alg"] in {"SHA-256", "SHA-384", "SHA-512"} for item in component["hashes"]):
            add_finding("no-hash", "Component has no supported strong cryptographic hash", "sbom_integrity",
                        "medium", "high", "No supported SHA-256, SHA-384 or SHA-512 package hash was supplied.",
                        "Record a trusted SHA-256 or stronger package artifact digest at build or acquisition time.")
        if not component["licenses"]:
            add_finding("no-license", "Component has no declared license", "sbom_governance",
                        "low", "medium", "The SBOM contains no recognized license identifier for this component.",
                        "Populate license metadata from authoritative package or source records; do not infer a license.")
        for advisory in advisories:
            if component["purl"] == advisory["purl"] and component["version"] in advisory["affected_versions"]:
                severity = advisory["severity"]
                add_finding("advisory-" + hashlib.sha256(advisory["id"].encode()).hexdigest()[:10],
                            f"Exact-version advisory match: {advisory['id']}", "known_vulnerability",
                            severity, "medium",
                            "Local advisory feed contains this exact purl and version.",
                            "Review the advisory and vendor guidance; verify fixed-version semantics before changing dependencies.")
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f["severity"]], f["asset_id"], f["finding_id"]))
    return {
        "schema_version": "1.0", "tool": TOOL_NAME, "generated_at": observed_at,
        "sbom_formats": formats, "summary": {"component_count": len(components),
        "dependency_edge_count": len(edges), "finding_count": len(findings)},
        "assets": assets, "components": components_out, "findings": findings,
        "evidence": evidence_records, "evidence_payloads": evidence_payloads,
        "dependency_edges": edges,
        "limitations": [
            "Offline analysis only; no registry, repository or vulnerability database lookup.",
            "Advisory matching uses exact purl and exact version strings only; version ranges, distro backports and aliases are not resolved.",
            "Missing metadata is a completeness signal, not proof of compromise or legal non-compliance.",
            "Dependency edges are checked for reference integrity; reachability, cycles and build/runtime usage are not inferred.",
            "SBOM claims and supplied hashes are not authenticated by this tool."
        ]
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sbom", required=True, help="CycloneDX 1.4-1.6 or SPDX 2.3 JSON file")
    parser.add_argument("--advisories", help="optional local JSON feed: {advisories:[{id,purl,affected_versions,severity}]}")
    parser.add_argument("--out", help="write JSON report to this path")
    args = parser.parse_args()
    try:
        sbom = load_json(args.sbom, MAX_SBOM_BYTES)
        advisory_doc = load_json(args.advisories, MAX_ADVISORY_BYTES) if args.advisories else None
        report = analyze(sbom, advisory_doc)
        rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        if args.out:
            Path(args.out).write_text(rendered, encoding="utf-8")
        else:
            print(rendered, end="")
        return 0
    except (OSError, ValueError, TypeError) as exc:
        print(f"supply-chain-hunter: refused: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
