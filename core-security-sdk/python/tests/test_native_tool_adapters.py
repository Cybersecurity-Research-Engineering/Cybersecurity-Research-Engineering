import hashlib
import unittest

from core_security_sdk.adapters import bundle_from_observations
from core_security_sdk.native_tool_adapters import (
    NativeReportError,
    observations_from_api_contract_audit,
    observations_from_exposure_graph,
    observations_from_ghost_path,
    observations_from_header_check,
    observations_from_patch_verify,
    observations_from_surface_scout,
    observations_from_vuln_proof,
)

NOW = "2026-12-15T08:00:00Z"


def evidence(evidence_id="ev-1", content="role has an explicitly granted permission"):
    return {
        "evidence_id": evidence_id,
        "source": "test://evidence/1",
        "observed_at": NOW,
        "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
        "integrity": "content_verified",
    }


def bundle(name, adapter, report):
    return bundle_from_observations(name, adapter(report), observed_at=NOW)


class NativeToolAdapterTests(unittest.TestCase):
    def test_surface_scout_offline_scope(self):
        report = {
            "schema_version": "1.0", "mode": "offline_inventory_only",
            "network_activity": False,
            "assets": [{
                "host": "portal.example.test", "in_scope": True,
                "decision": "allow_exact_match", "source": "inventory.csv",
            }],
        }
        result = bundle("SurfaceScout", observations_from_surface_scout, report)
        self.assertEqual(result["assets"][0]["locator"], "host:portal.example.test")
        self.assertEqual(result["findings"], [])

    def test_vuln_proof_range_match_remains_potential(self):
        report = {
            "schema_version": "1.0", "mode": "offline_osv_and_legacy_advisory_matching",
            "network_activity": False,
            "results": [{
                "asset_id": "host-1", "package": "openssl", "version": "3.0.7-27.el9",
                "ecosystem": "Rocky Linux:9", "advisory_id": "RLSA-EXAMPLE",
                "status": "potential_match", "match": "ECOSYSTEM_range",
                "evidence": {
                    "package_identity": "ecosystem_and_name",
                    "candidate_version": "3.0.7-27.el9",
                },
                "limitations": ["No runtime reachability evaluation."],
            }],
        }
        result = bundle("VulnProof", observations_from_vuln_proof, report)
        self.assertEqual(result["findings"][0]["status"], "potential_match")
        self.assertEqual(result["findings"][0]["severity"], "unknown")
        self.assertEqual(result["findings"][0]["confidence"], "low")

    def test_vuln_proof_inconclusive_is_not_promoted(self):
        report = {
            "schema_version": "1.0", "mode": "offline_osv_and_legacy_advisory_matching",
            "network_activity": False,
            "results": [{
                "asset_id": "host-1", "package": "library", "version": "1.2",
                "ecosystem": "Maven", "advisory_id": "GHSA-EXAMPLE",
                "status": "inconclusive", "evaluation": "version_semantics_unavailable",
                "evidence": {"candidate_version": "1.2"},
                "limitations": ["No Maven comparator."],
            }],
        }
        result = bundle("VulnProof", observations_from_vuln_proof, report)
        self.assertEqual(result["findings"][0]["status"], "inconclusive")
        self.assertEqual(result["findings"][0]["severity"], "unknown")

    def test_exposure_graph_models_explicit_identity_cloud_and_network_edges(self):
        report = {
            "schema_version": "1.1", "mode": "offline_explicit_evidence_graph",
            "network_activity": False,
            "nodes": [
                {"id": "asset:web", "kind": "asset", "label": "web frontend"},
                {"id": "identity:deploy", "kind": "identity", "label": "deploy principal"},
                {"id": "cloud:bucket", "kind": "cloud_resource", "label": "data bucket"},
                {"id": "network:https", "kind": "network_entity", "label": "HTTPS endpoint"},
                {"id": "finding:public", "kind": "finding", "label": "Public exposure", "severity": "high"},
            ],
            "edges": [
                {
                    "edge_id": "rel:permission", "from": "identity:deploy", "to": "cloud:bucket",
                    "relation": "has_permission", "evidence_refs": ["ev-1"],
                    "evidence_state": "content_verified",
                },
                {
                    "edge_id": "rel:exposure", "from": "cloud:bucket", "to": "network:https",
                    "relation": "exposes", "evidence_refs": ["ev-1"],
                    "evidence_state": "content_verified",
                },
                {
                    "from": "asset:web", "to": "finding:public", "relation": "has_finding",
                    "evidence_ref": "ev-1", "evidence_state": "content_verified",
                },
            ],
            "evidence": [evidence()],
        }
        result = bundle("ExposureGraph", observations_from_exposure_graph, report)
        self.assertEqual(len(result["assets"]), 4)
        self.assertEqual(len(result["findings"]), 3)
        self.assertTrue(any("not proof" in finding["description"] for finding in result["findings"]))

    def test_exposure_graph_rejects_dangling_or_evidence_free_relationships(self):
        report = {
            "schema_version": "1.1", "mode": "offline_explicit_evidence_graph",
            "network_activity": False,
            "nodes": [{"id": "identity:a", "kind": "identity", "label": "A"}],
            "edges": [{
                "edge_id": "rel:1", "from": "identity:a", "to": "missing",
                "relation": "assumes_role", "evidence_refs": ["ev-1"],
            }],
            "evidence": [evidence()],
        }
        with self.assertRaises(NativeReportError):
            observations_from_exposure_graph(report)

    def test_patch_verify_preserves_distro_comparator(self):
        report = {
            "schema_version": "1.1", "mode": "read_only_native_package_baseline_verification",
            "system_mutation": False,
            "results": [{
                "name": "openssl", "ecosystem": "Rocky Linux:9",
                "expected_state": "installed", "expected_version": "1:3.0.7-28.el9",
                "expected_architecture": "x86_64",
                "observed_packages": [{
                    "version": "1:3.0.7-27.el9", "architecture": "x86_64",
                    "state": "installed",
                }],
                "status": "differs_from_expected", "comparison": "rpm",
                "matched_version": None, "reasons": ["native_package_version_ordering_differs"],
                "limitations": ["Runtime process state is not verified."],
            }],
        }
        result = bundle("PatchVerify", observations_from_patch_verify, report)
        self.assertEqual(result["assets"][0]["locator"], "package:Rocky Linux:9/openssl")
        self.assertEqual(result["findings"][0]["status"], "differs_from_expected")
        self.assertIn("native comparison=rpm", result["findings"][0]["description"])

    def test_ghostpath_only_claims_content_verified_path_when_all_edges_are_verified(self):
        report = {
            "schema_version": "1.1", "mode": "offline_explicit_relationships_only",
            "network_activity": False, "start": "user:alice", "targets": ["cloud:bucket"],
            "max_depth": 8,
            "nodes": [
                {"id": "user:alice", "kind": "human", "label": "Alice"},
                {"id": "role:reader", "kind": "role", "label": "Reader"},
                {"id": "cloud:bucket", "kind": "cloud_resource", "label": "Bucket"},
            ],
            "relationships": [
                {"from": "user:alice", "to": "role:reader", "permission": "assume_role",
                 "evidence_ref": "ev-1", "evidence_state": "content_verified"},
                {"from": "role:reader", "to": "cloud:bucket", "permission": "read_bucket",
                 "evidence_ref": "ev-2", "evidence_state": "digest_declared_not_content_verified"},
            ],
            "evidence": [
                evidence("ev-1"),
                {"evidence_id": "ev-2", "source": "cloud-policy://role",
                 "observed_at": NOW, "sha256": "a" * 64,
                 "integrity": "digest_declared_not_content_verified"},
            ],
            "candidate_paths": [{
                "nodes": ["user:alice", "role:reader", "cloud:bucket"],
                "edges": [
                    {"from": "user:alice", "to": "role:reader", "permission": "assume_role",
                     "evidence_ref": "ev-1", "evidence_state": "content_verified"},
                    {"from": "role:reader", "to": "cloud:bucket", "permission": "read_bucket",
                     "evidence_ref": "ev-2", "evidence_state": "digest_declared_not_content_verified"},
                ],
                "evidence_complete": False,
                "evidence_references_present": True,
                "interpretation": "modeled_permission_path_not_proof_of_compromise",
            }],
            "truncated": False,
        }
        result = bundle("GhostPath", observations_from_ghost_path, report)
        candidate = [finding for finding in result["findings"] if finding["status"] == "candidate_path"]
        self.assertEqual(len(candidate), 1)
        self.assertEqual(candidate[0]["severity"], "unknown")
        self.assertEqual(candidate[0]["confidence"], "low")
        self.assertIn("content_verified=false", candidate[0]["description"])

    def test_header_check_attaches_finding_to_surface_host(self):
        report = {
            "schema_version": "1.0", "mode": "offline_header_assessment",
            "network_activity": False,
            "assets": [{
                "url": "https://portal.example.test/login",
                "host": "portal.example.test", "status": 200,
            }],
            "findings": [{
                "finding_id": "hc:1", "rule_id": "HC-HSTS-MISSING",
                "target": "https://portal.example.test/login",
                "title": "Strict-Transport-Security is missing",
                "category": "http_security_headers", "severity": "medium",
                "confidence": "high", "status": "observed",
                "description": "No HSTS header was captured.",
                "remediation": "Add a reviewed HSTS policy.",
            }],
        }
        result = bundle("HeaderCheck", observations_from_header_check, report)
        self.assertEqual(result["assets"][0]["locator"], "host:portal.example.test")
        self.assertEqual(result["findings"][0]["category"], "http_security_headers")

    def test_api_contract_audit_maps_operation_findings(self):
        report = {
            "schema_version": "1.0", "mode": "offline_openapi_security_audit",
            "network_activity": False, "openapi_version": "3.1.0",
            "document_ref": "payments-api", "operation_count": 1,
            "findings": [{
                "finding_id": "aca:1", "rule_id": "ACA-OPERATION-PUBLIC",
                "target": "payments-api#paths./payments.get",
                "location": "paths./payments.get",
                "title": "Operation has no effective authentication requirement",
                "category": "openapi_security_contract", "severity": "high",
                "confidence": "high", "status": "observed",
                "description": "No security requirement is declared.",
                "remediation": "Declare the required security scheme.",
            }],
        }
        result = bundle("APIContractAudit", observations_from_api_contract_audit, report)
        self.assertEqual(result["assets"][0]["locator"], "openapi:payments-api")
        self.assertEqual(result["findings"][0]["severity"], "high")
        self.assertIn("ACA-OPERATION-PUBLIC", result["findings"][0]["description"])

    def test_wrong_mode_or_network_activity_is_rejected(self):
        with self.assertRaises(NativeReportError):
            observations_from_surface_scout({
                "schema_version": "1.0",
                "mode": "active_authorized_dns_and_tcp_assessment",
                "network_activity": True, "results": [],
            })

    def test_redaction_precedes_evidence_hashing(self):
        report = {
            "schema_version": "1.0", "mode": "offline_header_assessment",
            "network_activity": False,
            "assets": [{
                "url": "https://portal.example.test/", "host": "portal.example.test",
                "status": 200,
            }],
            "findings": [{
                "finding_id": "hc:secret", "rule_id": "HC-CSP-MISSING",
                "target": "https://portal.example.test/", "title": "CSP missing",
                "category": "http_security_headers", "severity": "medium",
                "confidence": "high", "status": "observed",
                "description": "Captured note: api_key=secret-value",
                "remediation": "Configure CSP.",
            }],
        }
        result = bundle("HeaderCheck", observations_from_header_check, report)
        payload = str(result["evidence_payloads"])
        self.assertNotIn("secret-value", payload)
        self.assertIn("[REDACTED]", payload)
        self.assertTrue(any(item["redacted"] for item in result["evidence"]))


if __name__ == "__main__":
    unittest.main()
