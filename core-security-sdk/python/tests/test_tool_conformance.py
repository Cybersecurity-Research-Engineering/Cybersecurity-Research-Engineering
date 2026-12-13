"""Cross-tool conformance tests for normalized observations from CRE tools.

These fixtures exercise the shared ingestion boundary, not the tools' CLI output
formats. Each tool must provide a small adapter that maps its native result into
this documented observation shape before claiming end-to-end interoperability.
"""
import unittest

from core_security_sdk import verify_evidence, validate_asset, validate_finding, validate_evidence
from core_security_sdk.adapters import bundle_from_observations

OBSERVED_AT = "2026-12-13T10:00:00Z"

TOOL_OBSERVATIONS = {
    "SurfaceScout": [{
        "locator": "host:portal.example.test",
        "asset_type": "host",
        "title": "Scoped host inventoried",
        "category": "asset_inventory",
        "severity": "info",
        "confidence": "high",
        "status": "inventoried",
        "description": "Host was present in the explicitly supplied inventory scope.",
    }],
    "VulnProof": [{
        "locator": "pkg:pypi/openssl@3.0.0",
        "asset_type": "software_component",
        "title": "Potential advisory match",
        "category": "known_vulnerability",
        "severity": "unknown",
        "confidence": "low",
        "status": "potential_match",
        "description": "Exact version string matched; this is not confirmation of exploitability.",
    }],
    "ExposureGraph": [{
        "locator": "host:portal.example.test",
        "asset_type": "host",
        "title": "Explicit asset-finding relationship",
        "category": "exposure_relationship",
        "severity": "unknown",
        "confidence": "medium",
        "status": "correlated",
        "description": "Relationship is emitted only when an explicit asset identifier is present.",
    }],
    "PatchVerify": [{
        "locator": "pkg:pypi/openssl@3.0.0",
        "asset_type": "software_component",
        "title": "Package differs from expected baseline",
        "category": "patch_verification",
        "severity": "medium",
        "confidence": "high",
        "status": "differs_from_expected",
        "description": "Exact installed and expected version strings differ.",
    }],
    "GhostPath": [{
        "locator": "identity:principal:analyst@example.test",
        "asset_type": "identity",
        "title": "Candidate identity permission path",
        "category": "identity_relationship",
        "severity": "unknown",
        "confidence": "low",
        "status": "candidate_path",
        "description": "A modeled relationship path is not proof of compromise.",
    }],
}


class CrossToolContractConformanceTests(unittest.TestCase):
    def test_all_tool_observations_normalize_to_shared_contracts(self):
        bundles = {
            tool: bundle_from_observations(tool, observations, observed_at=OBSERVED_AT)
            for tool, observations in TOOL_OBSERVATIONS.items()
        }

        for tool, bundle in bundles.items():
            with self.subTest(tool=tool):
                self.assertTrue(bundle["assets"])
                self.assertEqual(len(bundle["findings"]), 1)
                self.assertEqual(len(bundle["evidence"]), 1)
                for asset in bundle["assets"]:
                    validate_asset(asset)
                for finding in bundle["findings"]:
                    validate_finding(finding)
                    self.assertEqual(finding["source_tool"], tool)
                    self.assertIn(finding["asset_id"], {
                        asset["asset_id"] for asset in bundle["assets"]
                    })
                payloads = {
                    item["evidence_id"]: item["content"].encode("utf-8")
                    for item in bundle["evidence_payloads"]
                }
                for evidence in bundle["evidence"]:
                    validate_evidence(evidence)
                    self.assertIn(evidence["evidence_id"], payloads)
                    self.assertTrue(verify_evidence(
                        evidence, payloads[evidence["evidence_id"]]
                    ))

    def test_shared_locator_produces_same_asset_identity_across_tools(self):
        surface = bundle_from_observations(
            "SurfaceScout", TOOL_OBSERVATIONS["SurfaceScout"],
            observed_at=OBSERVED_AT,
        )
        graph = bundle_from_observations(
            "ExposureGraph", TOOL_OBSERVATIONS["ExposureGraph"],
            observed_at=OBSERVED_AT,
        )
        self.assertEqual(
            surface["assets"][0]["asset_id"],
            graph["assets"][0]["asset_id"],
        )

    def test_vulnerability_match_is_not_promoted_to_confirmed(self):
        bundle = bundle_from_observations(
            "VulnProof", TOOL_OBSERVATIONS["VulnProof"],
            observed_at=OBSERVED_AT,
        )
        finding = bundle["findings"][0]
        self.assertEqual(finding["status"], "potential_match")
        self.assertEqual(finding["confidence"], "low")
        self.assertEqual(finding["severity"], "unknown")

    def test_candidate_identity_path_is_not_promoted_to_compromise(self):
        bundle = bundle_from_observations(
            "GhostPath", TOOL_OBSERVATIONS["GhostPath"],
            observed_at=OBSERVED_AT,
        )
        finding = bundle["findings"][0]
        self.assertEqual(finding["status"], "candidate_path")
        self.assertEqual(finding["confidence"], "low")


if __name__ == "__main__":
    unittest.main()
