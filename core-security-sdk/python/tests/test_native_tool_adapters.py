import unittest

from core_security_sdk.adapters import bundle_from_observations
from core_security_sdk.native_tool_adapters import (
    NativeReportError,
    observations_from_exposure_graph,
    observations_from_ghost_path,
    observations_from_patch_verify,
    observations_from_surface_scout,
    observations_from_vuln_proof,
)


class NativeToolAdapterTests(unittest.TestCase):
    def test_surface_scout_native_report(self):
        report = {
            "schema_version": "1.0", "mode": "offline_inventory_only",
            "network_activity": False,
            "assets": [{
                "host": "portal.example.test", "in_scope": True,
                "decision": "allow_exact_match", "source": "inventory.csv",
            }],
        }
        observations = observations_from_surface_scout(report)
        bundle = bundle_from_observations("SurfaceScout", observations, observed_at="2026-12-13T10:00:00Z")
        self.assertEqual(bundle["assets"][0]["locator"], "host:portal.example.test")
        self.assertEqual(bundle["findings"], [])

    def test_vuln_proof_keeps_potential_match_uncertain(self):
        report = {
            "schema_version": "1.0", "mode": "offline_only", "network_activity": False,
            "results": [{
                "asset_id": "asset-123", "package": "openssl", "version": "3.0.0",
                "ecosystem": "deb", "advisory_id": "ADV-1", "status": "potential_match",
                "confidence": "limited_exact_version",
                "evidence": {"match": "exact_version_string"},
                "limitations": ["No vendor-backport evaluation."],
            }],
        }
        observations = observations_from_vuln_proof(report)
        bundle = bundle_from_observations("VulnProof", observations, observed_at="2026-12-13T10:00:00Z")
        finding = bundle["findings"][0]
        self.assertEqual(finding["status"], "potential_match")
        self.assertEqual(finding["severity"], "unknown")
        self.assertEqual(finding["confidence"], "low")
        self.assertEqual(bundle["assets"][0]["locator"], "asset-id:asset-123")

    def test_exposure_graph_requires_explicit_asset_to_finding_edge(self):
        report = {
            "schema_version": "1.0", "mode": "offline_explicit_links_only",
            "network_activity": False,
            "nodes": [
                {"id": "asset-123", "kind": "asset", "label": "server"},
                {"id": "finding-1", "kind": "finding", "label": "Known issue", "severity": "high"},
            ],
            "edges": [{
                "from": "asset-123", "to": "finding-1",
                "relation": "has_finding", "evidence_ref": "evidence-1",
            }],
        }
        observations = observations_from_exposure_graph(report)
        bundle = bundle_from_observations("ExposureGraph", observations, observed_at="2026-12-13T10:00:00Z")
        self.assertEqual(len(bundle["assets"]), 1)
        self.assertEqual(len(bundle["findings"]), 1)
        self.assertEqual(bundle["findings"][0]["asset_id"], bundle["assets"][0]["asset_id"])

    def test_exposure_graph_rejects_inferred_or_dangling_edges(self):
        report = {
            "schema_version": "1.0", "mode": "offline_explicit_links_only",
            "network_activity": False,
            "nodes": [{"id": "asset-123", "kind": "asset", "label": "server"}],
            "edges": [{"from": "asset-123", "to": "missing", "relation": "has_finding"}],
        }
        with self.assertRaises(NativeReportError):
            observations_from_exposure_graph(report)

    def test_patch_verify_native_report(self):
        report = {
            "schema_version": "1.0", "mode": "offline_inventory_verification",
            "system_mutation": False,
            "results": [{
                "name": "openssl", "ecosystem": "deb", "expected_version": "3.0.1",
                "observed_versions": ["3.0.0"], "status": "differs_from_expected",
                "comparison": "exact_string", "limitations": ["No backport evaluation."],
            }],
        }
        observations = observations_from_patch_verify(report)
        bundle = bundle_from_observations("PatchVerify", observations, observed_at="2026-12-13T10:00:00Z")
        self.assertEqual(bundle["assets"][0]["locator"], "package:deb/openssl")
        self.assertEqual(bundle["findings"][0]["status"], "differs_from_expected")

    def test_ghost_path_native_report_preserves_candidate_only_semantics(self):
        report = {
            "schema_version": "1.0", "mode": "offline_explicit_relationships_only",
            "network_activity": False, "start": "user:alice", "targets": ["host:prod"],
            "truncated": False,
            "candidate_paths": [{
                "nodes": ["user:alice", "group:ops", "host:prod"],
                "edges": [
                    {"from": "user:alice", "to": "group:ops", "permission": "member"},
                    {"from": "group:ops", "to": "host:prod", "permission": "admin"},
                ],
                "evidence_complete": False,
            }],
        }
        observations = observations_from_ghost_path(report)
        bundle = bundle_from_observations("GhostPath", observations, observed_at="2026-12-13T10:00:00Z")
        self.assertEqual(bundle["findings"][0]["status"], "candidate_path")
        self.assertEqual(bundle["findings"][0]["severity"], "unknown")
        self.assertEqual(bundle["findings"][0]["confidence"], "low")
        self.assertIn("not proof of compromise", bundle["findings"][0]["description"])

    def test_wrong_mode_is_rejected(self):
        with self.assertRaises(NativeReportError):
            observations_from_surface_scout({
                "schema_version": "1.0", "mode": "active_scan",
                "network_activity": False, "assets": [],
            })

    def test_surface_scout_rejects_inconsistent_scope_decision(self):
        with self.assertRaises(NativeReportError):
            observations_from_surface_scout({
                "schema_version": "1.0", "mode": "offline_inventory_only",
                "network_activity": False,
                "assets": [{
                    "host": "outside.example.test", "in_scope": True,
                    "decision": "not_explicitly_allowed", "source": "inventory.csv",
                }],
            })

    def test_patch_verify_rejects_false_match_claim(self):
        with self.assertRaises(NativeReportError):
            observations_from_patch_verify({
                "schema_version": "1.0", "mode": "offline_inventory_verification",
                "system_mutation": False,
                "results": [{
                    "name": "openssl", "ecosystem": "deb", "expected_version": "3.0.1",
                    "observed_versions": ["3.0.0"], "status": "matches_expected",
                    "comparison": "exact_string", "limitations": [],
                }],
            })

    def test_ghost_path_rejects_path_that_does_not_end_at_target(self):
        with self.assertRaises(NativeReportError):
            observations_from_ghost_path({
                "schema_version": "1.0", "mode": "offline_explicit_relationships_only",
                "network_activity": False, "start": "user:alice", "targets": ["host:prod"],
                "truncated": False,
                "candidate_paths": [{
                    "nodes": ["user:alice", "group:ops"],
                    "edges": [{"from": "user:alice", "to": "group:ops", "permission": "member"}],
                    "evidence_complete": False,
                }],
            })


if __name__ == "__main__":
    unittest.main()
