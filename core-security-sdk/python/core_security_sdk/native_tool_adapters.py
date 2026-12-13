"""Strict adapters from native CRE tool reports to shared SDK observations.

These adapters intentionally preserve each tool's epistemic limits. They do not
infer exploitability, reachability, compromise, or relationships absent from the
native report. Call bundle_from_observations() on the returned observations.
"""
from __future__ import annotations

from typing import Any


class NativeReportError(ValueError):
    """A native tool report is malformed or internally inconsistent."""


def _object(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise NativeReportError(f"{where} must be an object")
    return value


def _array(value: Any, where: str) -> list[Any]:
    if not isinstance(value, list):
        raise NativeReportError(f"{where} must be an array")
    return value


def _text(value: Any, where: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not allow_empty and not value.strip()):
        raise NativeReportError(f"{where} must be {'text' if allow_empty else 'non-empty text'}")
    return value


def _report(value: Any, mode: str) -> dict[str, Any]:
    report = _object(value, "report")
    if report.get("schema_version") != "1.0":
        raise NativeReportError("report.schema_version must be '1.0'")
    if report.get("mode") != mode:
        raise NativeReportError(f"report.mode must be {mode!r}")
    return report


def observations_from_surface_scout(value: Any) -> list[dict[str, Any]]:
    report = _report(value, "offline_inventory_only")
    if report.get("network_activity") is not False:
        raise NativeReportError("SurfaceScout report must explicitly declare network_activity=false")
    observations = []
    for index, raw in enumerate(_array(report.get("assets"), "report.assets")):
        item = _object(raw, f"report.assets[{index}]")
        host = _text(item.get("host"), f"report.assets[{index}].host")
        in_scope = item.get("in_scope")
        if not isinstance(in_scope, bool):
            raise NativeReportError(f"report.assets[{index}].in_scope must be boolean")
        decision = _text(item.get("decision"), f"report.assets[{index}].decision")
        if decision not in {"allow_exact_match", "deny_exact_match", "not_explicitly_allowed"}:
            raise NativeReportError(f"report.assets[{index}].decision is invalid")
        if in_scope != (decision == "allow_exact_match"):
            raise NativeReportError(f"report.assets[{index}] has inconsistent scope decision")
        source = _text(item.get("source"), f"report.assets[{index}].source", allow_empty=True)
        observations.append({
            "locator": f"host:{host}",
            "asset_type": "host",
            "category": "asset_inventory",
            "status": decision,
            "description": f"Exact scope decision: in_scope={str(in_scope).lower()}; source={source}.",
            "scope_included": in_scope,
            "network_activity": False,
        })
    return observations


def observations_from_vuln_proof(value: Any) -> list[dict[str, Any]]:
    report = _report(value, "offline_only")
    if report.get("network_activity") is not False:
        raise NativeReportError("VulnProof report must explicitly declare network_activity=false")
    observations = []
    for index, raw in enumerate(_array(report.get("results"), "report.results")):
        item = _object(raw, f"report.results[{index}]")
        asset_id = _text(item.get("asset_id"), f"report.results[{index}].asset_id")
        package = _text(item.get("package"), f"report.results[{index}].package")
        version = _text(item.get("version"), f"report.results[{index}].version")
        ecosystem = _text(item.get("ecosystem"), f"report.results[{index}].ecosystem")
        advisory = _text(item.get("advisory_id"), f"report.results[{index}].advisory_id")
        if item.get("status") != "potential_match":
            raise NativeReportError("VulnProof adapter only accepts potential_match results")
        if item.get("confidence") != "limited_exact_version":
            raise NativeReportError(f"report.results[{index}].confidence is invalid")
        evidence = _object(item.get("evidence"), f"report.results[{index}].evidence")
        if evidence.get("match") != "exact_version_string":
            raise NativeReportError(f"report.results[{index}] lacks exact-version match evidence")
        limitations = _array(item.get("limitations"), f"report.results[{index}].limitations")
        if any(not isinstance(value, str) or not value for value in limitations):
            raise NativeReportError(f"report.results[{index}].limitations must contain non-empty strings")
        observations.append({}
            "locator": f"asset-id:{asset_id}",
            "asset_type": "asset",
            "title": f"Potential advisory match: {advisory}",
            "category": "known_vulnerability",
            "severity": "unknown",
            "confidence": "low",
            "status": "potential_match",
            "description": (
                f"Exact version string matched {ecosystem} package {package}@{version}. "
                "This is not confirmation of vulnerability applicability or exploitability. "
                f"Limitations: {' '.join(str(x) for x in limitations)}"
            ),
            "package": package,
            "package_version": version,
            "ecosystem": ecosystem,
            "advisory_id": advisory,
        })
    return observations


def observations_from_exposure_graph(value: Any) -> list[dict[str, Any]]:
    report = _report(value, "offline_explicit_links_only")
    if report.get("network_activity") is not False:
        raise NativeReportError("ExposureGraph report must explicitly declare network_activity=false")
    nodes = _array(report.get("nodes"), "report.nodes")
    edges = _array(report.get("edges"), "report.edges")
    assets: dict[str, dict[str, Any]] = {}
    findings: dict[str, dict[str, Any]] = {}
    for index, raw in enumerate(nodes):
        node = _object(raw, f"report.nodes[{index}]")
        node_id = _text(node.get("id"), f"report.nodes[{index}].id")
        kind = node.get("kind")
        if node_id in assets or node_id in findings:
            raise NativeReportError(f"duplicate graph node id: {node_id}")
        if kind == "asset":
            assets[node_id] = node
        elif kind == "finding":
            findings[node_id] = node
        else:
            raise NativeReportError(f"unsupported graph node kind at index {index}")
    observations = []
    for node_id, node in sorted(assets.items()):
        label = _text(node.get("label", node_id), f"asset node {node_id}.label")
        observations.append({
            "locator": f"asset-id:{node_id}",
            "asset_type": "asset",
            "category": "asset_inventory",
            "status": "correlated_asset",
            "description": f"ExposureGraph asset node: {label}.",
        })
    seen_edges = set()
    for index, raw in enumerate(edges):
        edge = _object(raw, f"report.edges[{index}]")
        source = _text(edge.get("from"), f"report.edges[{index}].from")
        target = _text(edge.get("to"), f"report.edges[{index}].to")
        relation = _text(edge.get("relation"), f"report.edges[{index}].relation")
        if relation != "has_finding":
            raise NativeReportError(f"edge {index} has unsupported relationship")
        if source not in assets or target not in findings:
            raise NativeReportError(f"edge {index} must link a known asset node to a known finding node")
        if (source, target, relation) in seen_edges:
            raise NativeReportError(f"duplicate graph edge at index {index}")
        seen_edges.add((source, target, relation))
        finding = findings[target]
        title = _text(finding.get("label", target), f"finding node {target}.label")
        severity = finding.get("severity", "unknown")
        if severity not in {"critical", "high", "medium", "low", "unknown"}:
            raise NativeReportError(f"finding node {target} has invalid severity")
        evidence_ref = edge.get("evidence_ref")
        if evidence_ref is not None:
            evidence_ref = _text(evidence_ref, f"edge {index}.evidence_ref")
        observations.append({
            "locator": f"asset-id:{source}",
            "asset_type": "asset",
            "title": title,
            "category": "exposure_relationship",
            "severity": severity,
            "confidence": "unknown",
            "status": "correlated",
            "description": f"Explicit graph relationship {relation} to finding node {target}; evidence_ref={evidence_ref or 'not supplied'}.",
        })
    return observations


def observations_from_patch_verify(value: Any) -> list[dict[str, Any]]:
    report = _report(value, "offline_inventory_verification")
    if report.get("system_mutation") is not False:
        raise NativeReportError("PatchVerify report must explicitly declare system_mutation=false")
    observations = []
    for index, raw in enumerate(_array(report.get("results"), "report.results")):
        item = _object(raw, f"report.results[{index}]")
        name = _text(item.get("name"), f"report.results[{index}].name")
        ecosystem = _text(item.get("ecosystem"), f"report.results[{index}].ecosystem")
        expected = _text(item.get("expected_version"), f"report.results[{index}].expected_version")
        status = item.get("status")
        if status not in {"matches_expected", "differs_from_expected", "inconclusive"}:
            raise NativeReportError(f"report.results[{index}].status is invalid")
        observed = _array(item.get("observed_versions"), f"report.results[{index}].observed_versions")
        if any(not isinstance(version, str) or not version for version in observed):
            raise NativeReportError(f"report.results[{index}].observed_versions must contain non-empty strings")
        if item.get("comparison") != "exact_string":
            raise NativeReportError(f"report.results[{index}].comparison must be exact_string")
        if status == "matches_expected" and expected not in observed:
            raise NativeReportError(f"report.results[{index}] claims a match without the expected version")
        if status == "differs_from_expected" and (not observed or expected in observed):
            raise NativeReportError(f"report.results[{index}] has inconsistent differs_from_expected status")
        if status == "inconclusive" and observed:
            raise NativeReportError(f"report.results[{index}] has observed versions but is inconclusive")
        severity = {"matches_expected": "info", "differs_from_expected": "medium", "inconclusive": "unknown"}[status]
        observations.append({
            "locator": f"package:{ecosystem}/{name}",
            "asset_type": "software_component",
            "title": f"Package baseline verification: {name}",
            "category": "patch_verification",
            "severity": severity,
            "confidence": "high" if status != "inconclusive" else "low",
            "status": status,
            "description": (
                f"Expected exact version {expected}; observed versions: "
                f"{', '.join(sorted(observed)) if observed else 'none'}. "
                f"Comparison={item.get('comparison', 'unspecified')}. "
                f"Limitations: {' '.join(str(x) for x in _array(item.get('limitations', []), 'limitations'))}"
            ),
        })
    return observations


def observations_from_ghost_path(value: Any) -> list[dict[str, Any]]:
    report = _report(value, "offline_explicit_relationships_only")
    if report.get("network_activity") is not False:
        raise NativeReportError("GhostPath report must explicitly declare network_activity=false")
    start = _text(report.get("start"), "report.start")
    targets = _array(report.get("targets"), "report.targets")
    if not targets or any(not isinstance(target, str) or not target for target in targets):
        raise NativeReportError("report.targets must contain non-empty strings")
    truncated = report.get("truncated")
    if not isinstance(truncated, bool):
        raise NativeReportError("report.truncated must be boolean")
    observations = []
    for index, raw in enumerate(_array(report.get("candidate_paths"), "report.candidate_paths")):
        path = _object(raw, f"report.candidate_paths[{index}]")
        nodes = _array(path.get("nodes"), f"candidate_paths[{index}].nodes")
        edges = _array(path.get("edges"), f"candidate_paths[{index}].edges")
        if len(nodes) < 2 or nodes[0] != start or any(not isinstance(node, str) or not node for node in nodes):
            raise NativeReportError(f"candidate_paths[{index}] has an invalid node path")
        if len(edges) != len(nodes) - 1:
            raise NativeReportError(f"candidate_paths[{index}] edge count does not match node path")
        if nodes[-1] not in targets:
            raise NativeReportError(f"candidate_paths[{index}] does not terminate at a requested target")
        edge_labels = []
        for edge_index, raw_edge in enumerate(edges):
            edge = _object(raw_edge, f"candidate_paths[{index}].edges[{edge_index}]")
            if edge.get("from") != nodes[edge_index] or edge.get("to") != nodes[edge_index + 1]:
                raise NativeReportError(f"candidate_paths[{index}] edge sequence does not match node path")
            permission = _text(edge.get("permission"), f"candidate_paths[{index}].edges[{edge_index}].permission")
            evidence_ref = edge.get("evidence_ref")
            if evidence_ref is not None:
                _text(evidence_ref, f"candidate_paths[{index}].edges[{edge_index}].evidence_ref")
            edge_labels.append(f"{nodes[edge_index]} -[{permission}]-> {nodes[edge_index + 1]}")
        complete = path.get("evidence_complete")
        if not isinstance(complete, bool):
            raise NativeReportError(f"candidate_paths[{index}].evidence_complete must be boolean")
        expected_complete = all(edge.get("evidence_ref") for edge in edges)
        if complete != expected_complete:
            raise NativeReportError(f"candidate_paths[{index}] evidence_complete flag is inconsistent")
        observations.append({
            "locator": f"identity:{start}",
            "asset_type": "identity",
            "title": "Candidate identity permission path",
            "category": "identity_relationship",
            "severity": "unknown",
            "confidence": "low",
            "status": "candidate_path_truncated" if truncated else "candidate_path",
            "description": (
                "Modeled relationship only; not proof of compromise or exploitability. "
                f"Path: {'; '.join(edge_labels)}. Evidence complete={str(complete).lower()}. "
                f"Overall search truncated={str(truncated).lower()}."
            ),
        })
    return observations
