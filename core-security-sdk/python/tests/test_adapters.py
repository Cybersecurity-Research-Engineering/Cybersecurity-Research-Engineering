import unittest
from datetime import datetime, timezone

from core_security_sdk.adapters import bundle_from_observations


class AdapterTests(unittest.TestCase):
    def test_tool_observation_becomes_shared_records(self):
        bundle = bundle_from_observations("VulnProof", [{
            "locator": "deb:openssl@3.0.0", "asset_type": "software_component",
            "title": "Potential advisory match", "category": "known_vulnerability",
            "severity": "high", "confidence": "low", "description": "Exact version match",
            "remediation": "Review vendor advisory."
        }], observed_at="2026-12-12T12:00:00Z")
        self.assertEqual(len(bundle["assets"]), 1)
        self.assertEqual(len(bundle["findings"]), 1)
        self.assertEqual(len(bundle["evidence"]), 1)
        self.assertEqual(bundle["findings"][0]["severity"], "high")

    def test_duplicate_asset_locators_are_deduplicated(self):
        bundle = bundle_from_observations("SurfaceScout", [
            {"locator": "host.example", "asset_type": "host"},
            {"locator": "host.example", "asset_type": "host"}
        ], observed_at="2026-12-12T12:00:00Z")
        self.assertEqual(len(bundle["assets"]), 1)
        self.assertEqual(len(bundle["evidence"]), 2)

    def test_malformed_observation_rejected(self):
        with self.assertRaises(ValueError):
            bundle_from_observations("test", [{"asset_type": "host"}])

    def test_unsupported_severity_degrades_to_unknown(self):
        bundle = bundle_from_observations("test", [{
            "locator": "x", "asset_type": "host", "title": "finding",
            "severity": "catastrophic"
        }], observed_at="2026-12-12T12:00:00Z")
        self.assertEqual(bundle["findings"][0]["severity"], "unknown")


if __name__ == "__main__":
    unittest.main()
