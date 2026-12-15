"""Strict adapters from native CRE tool reports to shared SDK observations.

The adapters keep each tool's evidence limits explicit. They accept local native
reports only and never infer exploitability, compromise, or permission edges.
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


def _text(value: Any, where: str, *, allow_empty: bool = False, limit: int = 8192) -> str:
    if not isinstance(value, str) or (not allow_empty and not value.strip()) or len(value) > limit:
        requirement = "text" if allow_empty else "non-empty text"
        raise NativeReportError(f"{where} must be {requirement} of at most {limit} characters")
    return value


def _report(
    value: Any,
    mode: str,
    schemas: tuple[str, ...] = ("1.0",),
    *,
    require_network_activity: bool = True,
) -> dict[str, Any]:
    report = _object(value, "report")
    if report.get("schema_version") not in schemas:
        raise NativeReportError(f"report.schema_version must be one of {schemas!r}")
    if report.get("mode") != mode:
        raise NativeReportError(f"report.mode must be {mode!r}")
    if require_network_activity and report.get("network_activity") is not False:
        raise NativeReportError("report must explicitly declare network_activity=false")
    return report


def _limitations(value: Any, where: str) -> list[str]:
    items = _array(value, where)
    for index, item in enumerate(items):
        _text(item, f"{where}[{index}]", limit=4096)
    return items


def _severity(value: Any, where: str) -> str:
    if not isinstance(value, str) or value not in {"info", "low", "medium", "high", "critical", "unknown"}:
        raise NativeReportError(f"{where} is invalid")
    return value


def _confidence(value: Any, where: str) -> str:
    if not isinstance(value, str) or value not in {"low", "medium", "high", "unknown"}:
        raise NativeReportError(f"{where} is invalid")
    return value


def observations_from_surface_scout(value: Any) -> list[dict[str, Any]]:
    report = _report(value, "offline_inventory_only")
    observations = []
    seen_hosts = set()
    for index, raw in enumerate(_array(report.get("assets"), "report.assets")):
        item = _object(raw, f"report.assets[{index}]")
        hostname = _text(item.get("host"), f"report.assets[{index}].host", limit=253).lower()
        if hostname in seen_hosts:
            raise NativeReportError(f"duplicate SurfaceScout host: {hostname}")
        seen_hosts.add(hostname)
        in_scope = item.get("in_scope")
        if not isinstance(in_scope, bool):
            raise NativeReportError(f"report.assets[{index}].in_scope must be boolean")
        decision = _text(item.get("decision"), f"report.assets[{index}].decision", limit=64)
        if decision not in {"allow_exact_match", "deny_exact_match", "not_explicitly_allowed"}:
            raise NativeReportError(f"report.assets[{index}].decision is invalid")
        if in_scope != (decision == "allow_exact_match"):
            raise NativeReportError(f"report.assets[{index}] has inconsistent scope decision")
        source = _text(item.get("source"), f"report.assets[{index}].source", allow_empty=True, limit=1024)
        observations.append({
            "locator": f"host:{hostname}",
            "asset_type": "host",
            "category": "asset_inventory",
            "status": decision,
            "scope_included": in_scope,
            "description": f"Exact-host inventory scope decision; source={source}. No network activity was performed.",
        })
    return observations


def observations_from_vuln_proof(value: Any) -> list[dict[str, Any]]:
    report = _report(value, "offline_osv_and_legacy_advisory_matching")
    observations = []
    for index, raw in enumerate(_array(report.get("results"), "report.results")):
        item = _object(raw, f"report.results[{index}]")
        asset_id = _text(item.get("asset_id"), f"report.results[{index}].asset_id", limit=128)
        package = _text(item.get("package"), f"report.results[{index}].package", limit=512)
        version = _text(item.get("version"), f"report.results[{index}].version", limit=256)
        ecosystem = _text(item.get("ecosystem"), f"report.results[{index}].ecosystem", limit=256)
        advisory = _text(item.get("advisory_id"), f"report.results[{index}].advisory_id", limit=256)
        status = item.get("status")
        if status not in {"potential_match", "inconclusive"}:
            raise NativeReportError(f"report.results[{index}].status is invalid")
        match = item.get("match")
        if status == "potential_match":
            _text(match, f"report.results[{index}].match", limit=128)
        evidence = _object(item.get("evidence"), f"report.results[{index}].evidence")
        if evidence.get("candidate_version") != version:
            raise NativeReportError(f"report.results[{index}] candidate version does not match its evidence")
        limitations = _limitations(item.get("limitations"), f"report.results[{index}].limitations")
        observations.append({
            "locator": f"asset-id:{asset_id}",
            "asset_type": "asset",
            "title": f"Potential advisory match: {advisory}" if status == "potential_match" else f"Inconclusive advisory evaluation: {advisory}",
            "category": "known_vulnerability",
            "severity": "unknown",
            "confidence": "low",
            "status": status,
            "description": (
                f"{ecosystem} package {package}@{version}; advisory {advisory}; "
                f"range match={match if match is not None else 'not established'}. "
                f"Evidence: {evidence}. Limitations: {' '.join(limitations)}"
            ),
            "package": package,
            "package_version": version,
            "ecosystem": ecosystem,
            "advisory_id": advisory,
        })
    return observations


def observations_from_exposure_graph(value: Any) -> list[dict[str, Any]]:
    report = _report(value, "offline_explicit_evidence_graph", ("1.1",))
    nodes = _array(report.get("nodes"), "report.nodes")
    edges = _array(report.get("edges"), "report.edges")
    evidence = _array(report.get("evidence"), "report.evidence")
    evidence_by_id = {}
    for index, raw in enumerate(evidence):
        item = _object(raw, f"report.evidence[{index}]")
        evidence_id = _text(item.get("evidence_id"), f"report.evidence[{index}].evidence_id", limit=128)
        if evidence_id in evidence_by_id:
            raise NativeReportError(f"duplicate evidence identifier {evidence_id!r}")
        digest = _text(item.get("sha256"), f"report.evidence[{index}].sha256", limit=64)
        if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
            raise NativeReportError(f"report.evidence[{index}].sha256 is invalid")
        integrity = item.get("integrity")
        if integrity not in {"content_verified", "digest_declared_not_content_verified"}:
            raise NativeReportError(f"report.evidence[{index}].integrity is invalid")
        evidence_by_id[evidence_id] = item

    node_by_id: dict[str, dict[str, Any]] = {}
    locator_by_id: dict[str, str] = {}
    observations = []
    kind_to_type = {
        "asset": ("asset", "asset-id"),
        "identity": ("identity", "identity-id"),
        "network_entity": ("network_entity", "network-entity"),
        "cloud_resource": ("cloud_resource", "cloud-resource"),
    }
    for index, raw in enumerate(nodes):
        node = _object(raw, f"report.nodes[{index}]")
        node_id = _text(node.get("id"), f"report.nodes[{index}].id", limit=256)
        if node_id in node_by_id:
            raise NativeReportError(f"duplicate graph node id: {node_id}")
        kind = node.get("kind")
        if kind == "finding":
            node_by_id[node_id] = node
            continue
        if kind not in kind_to_type:
            raise NativeReportError(f"report.nodes[{index}].kind is unsupported")
        asset_type, prefix = kind_to_type[kind]
        label = _text(node.get("label", node_id), f"report.nodes[{index}].label", limit=512)
        locator = f"{prefix}:{node_id}"
        locator_by_id[node_id] = locator
        node_by_id[node_id] = node
        observations.append({
            "locator": locator,
            "asset_type": asset_type,
            "category": "exposure_graph_node",
            "status": "modeled_node",
            "description": f"Explicit ExposureGraph {kind} node: {label}.",
        })

    seen_edge_ids = set()
    seen_edges = set()
    for index, raw in enumerate(edges):
        edge = _object(raw, f"report.edges[{index}]")
        source = _text(edge.get("from"), f"report.edges[{index}].from", limit=256)
        target = _text(edge.get("to"), f"report.edges[{index}].to", limit=256)
        relation = _text(edge.get("relation"), f"report.edges[{index}].relation", limit=128)
        if source not in node_by_id or target not in node_by_id:
            raise NativeReportError(f"report.edges[{index}] references an unknown graph node")
        edge_id = edge.get("edge_id")
        if edge_id is not None:
            edge_id = _text(edge_id, f"report.edges[{index}].edge_id", limit=256)
            if edge_id in seen_edge_ids:
                raise NativeReportError(f"duplicate graph edge id: {edge_id}")
            seen_edge_ids.add(edge_id)
        unique_key = (source, target, relation, edge_id)
        if unique_key in seen_edges:
            raise NativeReportError(f"duplicate graph edge at index {index}")
        seen_edges.add(unique_key)

        if "evidence_refs" in edge:
            refs = _array(edge["evidence_refs"], f"report.edges[{index}].evidence_refs")
        elif "evidence_ref" in edge and edge["evidence_ref"] is not None:
            refs = [edge["evidence_ref"]]
        else:
            refs = []
        normalized_refs = [_text(ref, f"report.edges[{index}].evidence_ref", limit=128) for ref in refs]
        for ref in normalized_refs:
            if ref not in evidence_by_id:
                # Finding links may carry an external evidence identifier from an upstream tool.
                if relation == "has_finding" and not edge_id:
                    continue
                raise NativeReportError(f"report.edges[{index}] references unknown evidence {ref!r}")
        evidence_state = edge.get("evidence_state", "missing")
        if evidence_state not in {
            "content_verified", "digest_declared_not_content_verified",
            "unresolved_external_reference", "missing",
        }:
            raise NativeReportError(f"report.edges[{index}].evidence_state is invalid")

        if relation == "has_finding":
            if node_by_id[source].get("kind") not in {"asset", "identity", "network_entity", "cloud_resource"}:
                raise NativeReportError(f"report.edges[{index}] has an invalid finding source")
            finding = node_by_id[target]
            if finding.get("kind") != "finding":
                raise NativeReportError(f"report.edges[{index}] must point to a finding node")
            locator = locator_by_id[source]
            title = _text(finding.get("label", target), f"finding {target}.label", limit=512)
            severity = _severity(finding.get("severity", "unknown"), f"finding {target}.severity")
            observations.append({
                "locator": locator,
                "asset_type": kind_to_type[node_by_id[source]["kind"]][0],
                "title": title,
                "category": "exposure_finding",
                "severity": severity,
                "confidence": "unknown",
                "status": "correlated",
                "description": (
                    f"Explicit has_finding edge to {target}; evidence_refs={normalized_refs}; "
                    f"evidence_state={evidence_state}. This correlation does not prove exploitability."
                ),
            })
        else:
            locator = locator_by_id[source]
            source_kind = node_by_id[source]["kind"]
            observations.append({
                "locator": locator,
                "asset_type": kind_to_type[source_kind][0],
                "title": f"Modeled relationship: {relation}",
                "category": "exposure_relationship",
                "severity": "unknown",
                "confidence": "low",
                "status": "modeled_relationship",
                "description": (
                    f"Explicit directed relationship {source} -[{relation}]-> {target}; "
                    f"evidence_refs={normalized_refs}; evidence_state={evidence_state}. "
                    "A modeled relationship is not proof of effective access or compromise."
                ),
            })
    return observations


def observations_from_patch_verify(value: Any) -> list[dict[str, Any]]:
    report = _report(
        value,
        "read_only_native_package_baseline_verification",
        ("1.1",),
        require_network_activity=False,
    )
    if report.get("system_mutation") is not False:
        raise NativeReportError("PatchVerify report must explicitly declare system_mutation=false")
    observations = []
    for index, raw in enumerate(_array(report.get("results"), "report.results")):
        item = _object(raw, f"report.results[{index}]")
        name = _text(item.get("name"), f"report.results[{index}].name", limit=512)
        ecosystem = _text(item.get("ecosystem"), f"report.results[{index}].ecosystem", limit=256)
        status = item.get("status")
        if status not in {"matches_expected", "differs_from_expected", "inconclusive"}:
            raise NativeReportError(f"report.results[{index}].status is invalid")
        expected_state = item.get("expected_state")
        if expected_state not in {"installed", "absent"}:
            raise NativeReportError(f"report.results[{index}].expected_state is invalid")
        expected = item.get("expected_version")
        if expected_state == "installed":
            expected = _text(expected, f"report.results[{index}].expected_version", limit=256)
        elif expected is not None:
            _text(expected, f"report.results[{index}].expected_version", limit=256)
        observed = _array(item.get("observed_packages"), f"report.results[{index}].observed_packages")
        observed_labels = []
        for package_index, raw_package in enumerate(observed):
            package = _object(raw_package, f"report.results[{index}].observed_packages[{package_index}]")
            version = _text(package.get("version"), "observed version", limit=256)
            state_value = package.get("state")
            if state_value not in {"installed", "not_installed", "partially_installed", "unknown"}:
                raise NativeReportError("observed package state is invalid")
            architecture = package.get("architecture")
            if architecture is not None:
                architecture = _text(architecture, "observed architecture", limit=128)
            observed_labels.append(
                f"{version} ({state_value}{', ' + architecture if architecture else ''})"
            )
        comparison = item.get("comparison")
        if not isinstance(comparison, str) or not comparison:
            raise NativeReportError(f"report.results[{index}].comparison is invalid")
        if status == "matches_expected" and comparison == "unavailable":
            raise NativeReportError(f"report.results[{index}] claims a match with unavailable comparison")
        limitations = _limitations(item.get("limitations"), f"report.results[{index}].limitations")
        expected_arch = item.get("expected_architecture")
        if expected_arch is not None:
            expected_arch = _text(expected_arch, f"report.results[{index}].expected_architecture", limit=128)
        severity = {
            "matches_expected": "info",
            "differs_from_expected": "medium",
            "inconclusive": "unknown",
        }[status]
        observations.append({
            "locator": f"package:{ecosystem}/{name}",
            "asset_type": "software_component",
            "title": f"Package baseline verification: {name}",
            "category": "patch_verification",
            "severity": severity,
            "confidence": "high" if status != "inconclusive" else "low",
            "status": status,
            "description": (
                f"Expected state={expected_state}, expected version={expected}, "
                f"architecture={expected_arch}; observed={observed_labels}; "
                f"native comparison={comparison}. Limitations: {' '.join(limitations)}"
            ),
        })
    return observations


def observations_from_ghost_path(value: Any) -> list[dict[str, Any]]:
    report = _report(value, "offline_explicit_relationships_only", ("1.1",))
    start = _text(report.get("start"), "report.start", limit=512)
    targets = _array(report.get("targets"), "report.targets")
    if not targets:
        raise NativeReportError("report.targets must be non-empty")
    targets = [_text(target, "report.targets entry", limit=512) for target in targets]
    if len(set(targets)) != len(targets):
        raise NativeReportError("report.targets must not contain duplicates")
    truncated = report.get("truncated")
    if not isinstance(truncated, bool):
        raise NativeReportError("report.truncated must be boolean")
    nodes = _array(report.get("nodes"), "report.nodes")
    node_by_id = {}
    observations = []
    kind_map = {
        "human": "identity", "service_account": "identity", "service_principal": "identity",
        "managed_identity": "identity", "workload_identity": "identity",
        "machine_identity": "identity", "role": "identity", "group": "identity",
        "identity": "identity", "principal": "identity", "user": "identity",
        "service": "identity", "asset": "asset", "host": "asset",
        "cloud_resource": "cloud_resource", "network_entity": "network_entity",
        "endpoint": "network_entity",
    }
    for index, raw in enumerate(nodes):
        node = _object(raw, f"report.nodes[{index}]")
        node_id = _text(node.get("id"), f"report.nodes[{index}].id", limit=512)
        if node_id in node_by_id:
            raise NativeReportError(f"duplicate GhostPath node id: {node_id}")
        kind = _text(node.get("kind"), f"report.nodes[{index}].kind", limit=64)
        if kind not in kind_map:
            raise NativeReportError(f"unsupported GhostPath node kind: {kind}")
        label = _text(node.get("label", node_id), f"report.nodes[{index}].label", limit=512)
        node_by_id[node_id] = node
        observations.append({
            "locator": f"{kind_map[kind]}-id:{node_id}",
            "asset_type": kind_map[kind],
            "category": "ghostpath_node",
            "status": "modeled_node",
            "description": f"Explicit GhostPath {kind} node: {label}.",
        })

    evidence_records = _array(report.get("evidence"), "report.evidence")
    evidence_by_id = {}
    for index, raw in enumerate(evidence_records):
        record = _object(raw, f"report.evidence[{index}]")
        evidence_id = _text(record.get("evidence_id"), "evidence_id", limit=128)
        if evidence_id in evidence_by_id:
            raise NativeReportError(f"duplicate GhostPath evidence ID: {evidence_id}")
        if record.get("integrity") not in {
            "content_verified", "digest_declared_not_content_verified"
        }:
            raise NativeReportError(f"GhostPath evidence {evidence_id} has invalid integrity state")
        evidence_by_id[evidence_id] = record

    relationships = _array(report.get("relationships"), "report.relationships")
    for index, raw in enumerate(relationships):
        edge = _object(raw, f"report.relationships[{index}]")
        source = _text(edge.get("from"), "relationship.from", limit=512)
        target = _text(edge.get("to"), "relationship.to", limit=512)
        if source not in node_by_id or target not in node_by_id:
            raise NativeReportError("GhostPath relationship references an unknown node")
        permission = _text(edge.get("permission"), "relationship.permission", limit=256)
        evidence_ref = _text(edge.get("evidence_ref"), "relationship.evidence_ref", limit=128)
        if evidence_ref not in evidence_by_id:
            raise NativeReportError("GhostPath relationship references unknown evidence")
        evidence_state = edge.get("evidence_state")
        if evidence_state != evidence_by_id[evidence_ref].get("integrity"):
            raise NativeReportError("GhostPath relationship evidence state does not match registry")
        source_kind = node_by_id[source]["kind"]
        locator_kind = kind_map[source_kind]
        observations.append({
            "locator": f"{locator_kind}-id:{source}",
            "asset_type": locator_kind,
            "title": f"Modeled identity relationship: {permission}",
            "category": "identity_relationship",
            "severity": "unknown",
            "confidence": "low",
            "status": "modeled_relationship",
            "description": (
                f"Explicit directed relationship {source} -[{permission}]-> {target}; "
                f"evidence_ref={evidence_ref}; evidence_state={evidence_state}. "
                "This is not proof of effective access or compromise."
            ),
        })

    for index, raw in enumerate(_array(report.get("candidate_paths"), "report.candidate_paths")):
        path = _object(raw, f"report.candidate_paths[{index}]")
        path_nodes = _array(path.get("nodes"), f"candidate_paths[{index}].nodes")
        path_edges = _array(path.get("edges"), f"candidate_paths[{index}].edges")
        if len(path_nodes) < 2 or len(path_edges) != len(path_nodes) - 1:
            raise NativeReportError(f"candidate_paths[{index}] has inconsistent node/edge lengths")
        path_nodes = [_text(node, "candidate path node", limit=512) for node in path_nodes]
        if path_nodes[0] != start or path_nodes[-1] not in targets:
            raise NativeReportError(f"candidate_paths[{index}] does not match requested start/target")
        if any(node not in node_by_id for node in path_nodes):
            raise NativeReportError(f"candidate_paths[{index}] references an unknown node")
        complete_states = []
        edge_descriptions = []
        for edge_index, raw_edge in enumerate(path_edges):
            edge = _object(raw_edge, f"candidate_paths[{index}].edges[{edge_index}]")
            if edge.get("from") != path_nodes[edge_index] or edge.get("to") != path_nodes[edge_index + 1]:
                raise NativeReportError(f"candidate_paths[{index}] edge sequence is inconsistent")
            permission = _text(edge.get("permission"), "candidate path permission", limit=256)
            evidence_ref = _text(edge.get("evidence_ref"), "candidate path evidence_ref", limit=128)
            record = evidence_by_id.get(evidence_ref)
            if record is None:
                raise NativeReportError(f"candidate path references unknown evidence: {evidence_ref}")
            evidence_state = edge.get("evidence_state")
            if evidence_state != record.get("integrity"):
                raise NativeReportError("candidate path evidence state does not match registry")
            complete_states.append(evidence_state == "content_verified")
            edge_descriptions.append(
                f"{path_nodes[edge_index]} -[{permission}]-> {path_nodes[edge_index + 1]}"
            )
        complete = path.get("evidence_complete")
        if not isinstance(complete, bool) or complete != all(complete_states):
            raise NativeReportError(f"candidate_paths[{index}] evidence_complete is inconsistent")
        start_kind = node_by_id[start]["kind"]
        locator_kind = kind_map[start_kind]
        observations.append({
            "locator": f"{locator_kind}-id:{start}",
            "asset_type": locator_kind,
            "title": "Candidate identity permission path",
            "category": "identity_relationship",
            "severity": "unknown",
            "confidence": "low",
            "status": "candidate_path_search_truncated" if truncated else "candidate_path",
            "description": (
                f"Path: {'; '.join(edge_descriptions)}. "
                f"Every edge has registered evidence; content_verified={str(complete).lower()}. "
                f"Overall search truncated={str(truncated).lower()}. "
                "A candidate path is not proof of effective access or compromise."
            ),
        })
    return observations


def observations_from_header_check(value: Any) -> list[dict[str, Any]]:
    report = _report(value, "offline_header_assessment")
    assets = _array(report.get("assets"), "report.assets")
    findings = _array(report.get("findings"), "report.findings")
    host_by_url: dict[str, str] = {}
    observations = []
    seen = set()
    for index, raw in enumerate(assets):
        asset = _object(raw, f"report.assets[{index}]")
        url = _text(asset.get("url"), f"report.assets[{index}].url", limit=4096)
        hostname = _text(asset.get("host"), f"report.assets[{index}].host", limit=253).lower()
        if url in seen:
            raise NativeReportError(f"duplicate HeaderCheck response URL: {url}")
        seen.add(url)
        host_by_url[url] = hostname
        status = asset.get("status")
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
            raise NativeReportError(f"report.assets[{index}].status is invalid")
        observations.append({
            "locator": f"host:{hostname}",
            "asset_type": "host",
            "category": "asset_inventory",
            "status": "response_metadata_assessed",
            "description": f"HeaderCheck analyzed a locally captured response with status {status}; no network activity was performed.",
        })
    for index, raw in enumerate(findings):
        finding = _object(raw, f"report.findings[{index}]")
        target = _text(finding.get("target"), f"report.findings[{index}].target", limit=4096)
        if target not in host_by_url:
            raise NativeReportError(f"HeaderCheck finding target {target!r} has no matching response asset")
        rule_id = _text(finding.get("rule_id"), f"report.findings[{index}].rule_id", limit=128)
        severity = _severity(finding.get("severity"), f"report.findings[{index}].severity")
        confidence = _confidence(finding.get("confidence"), f"report.findings[{index}].confidence")
        title = _text(finding.get("title"), f"report.findings[{index}].title", limit=512)
        description = _text(finding.get("description"), f"report.findings[{index}].description", limit=8192)
        remediation = finding.get("remediation")
        if remediation is not None:
            remediation = _text(remediation, f"report.findings[{index}].remediation", limit=4096)
        observations.append({
            "locator": f"host:{host_by_url[target]}",
            "asset_type": "host",
            "title": title,
            "category": "http_security_headers",
            "severity": severity,
            "confidence": confidence,
            "status": _text(finding.get("status"), "finding.status", limit=64),
            "description": f"HeaderCheck rule {rule_id} on {target}: {description}",
            "remediation": remediation,
        })
    return observations


def observations_from_api_contract_audit(value: Any) -> list[dict[str, Any]]:
    report = _report(value, "offline_openapi_security_audit")
    document_ref = _text(report.get("document_ref"), "report.document_ref", limit=2048)
    findings = _array(report.get("findings"), "report.findings")
    locator = f"openapi:{document_ref}"
    observations = [{
        "locator": locator,
        "asset_type": "api_contract",
        "category": "api_contract_inventory",
        "status": "statically_reviewed",
        "description": "OpenAPI JSON contract was statically analyzed; no API requests or remote reference resolution occurred.",
    }]
    for index, raw in enumerate(findings):
        finding = _object(raw, f"report.findings[{index}]")
        rule_id = _text(finding.get("rule_id"), f"report.findings[{index}].rule_id", limit=128)
        location = _text(finding.get("location"), f"report.findings[{index}].location", limit=4096)
        severity = _severity(finding.get("severity"), f"report.findings[{index}].severity")
        confidence = _confidence(finding.get("confidence"), f"report.findings[{index}].confidence")
        title = _text(finding.get("title"), f"report.findings[{index}].title", limit=512)
        description = _text(finding.get("description"), f"report.findings[{index}].description", limit=8192)
        remediation = finding.get("remediation")
        if remediation is not None:
            remediation = _text(remediation, f"report.findings[{index}].remediation", limit=4096)
        observations.append({
            "locator": locator,
            "asset_type": "api_contract",
            "title": title,
            "category": "openapi_security_contract",
            "severity": severity,
            "confidence": confidence,
            "status": _text(finding.get("status"), "finding.status", limit=64),
            "description": f"APIContractAudit rule {rule_id} at {location}: {description}",
            "remediation": remediation,
        })
    return observations
