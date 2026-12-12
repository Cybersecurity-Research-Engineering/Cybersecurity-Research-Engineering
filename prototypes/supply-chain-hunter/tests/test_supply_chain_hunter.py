import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core_security_sdk import verify_evidence, asset_id_for_locator
from supply_chain_hunter import analyze, normalize_sbom, validate_advisories

NOW = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)


class SupplyChainHunterTests(unittest.TestCase):
    def cdx(self):
        return {
            "bomFormat": "CycloneDX", "specVersion": "1.6",
            "metadata": {"timestamp": "2026-12-12T11:00:00Z"},
            "components": [
                {"type": "library", "bom-ref": "pkg-a", "name": "demo",
                 "version": "1.2.3", "purl": "pkg:pypi/demo@1.2.3",
                 "hashes": [{"alg": "SHA-256", "content": "a" * 64}],
                 "licenses": [{"license": {"id": "MIT"}}]},
                {"type": "library", "bom-ref": "pkg-b", "name": "missing-meta",
                 "version": "0.1", "licenses": []}
            ],
            "dependencies": [{"ref": "pkg-a", "dependsOn": ["pkg-b"]}]
        }

    def test_cyclonedx_emits_language_neutral_contract_records(self):
        report = analyze(self.cdx(), now=NOW)
        self.assertEqual(report["summary"]["component_count"], 2)
        self.assertEqual(report["assets"][0]["schema_version"], "1.0")
        self.assertTrue(all(f["source_tool"] == "SupplyChainHunter" for f in report["findings"]))
        self.assertEqual(len(report["evidence"]), 2)
        self.assertEqual(len(report["evidence_payloads"]), 2)
        for metadata, payload in zip(report["evidence"], report["evidence_payloads"]):
            self.assertTrue(verify_evidence(metadata, payload["content"].encode("utf-8")))
        self.assertEqual(report["assets"][0]["asset_id"], asset_id_for_locator("pkg:pypi/demo@1.2.3"))


    def test_nested_cyclonedx_components_are_included(self):
        doc = self.cdx()
        doc["components"][0]["components"] = [{
            "type": "library", "bom-ref": "nested-ref", "name": "nested-lib",
            "version": "4.2", "purl": "pkg:pypi/nested-lib@4.2",
            "hashes": [{"alg": "SHA-256", "content": "c" * 64}],
            "licenses": [{"license": {"id": "MIT"}}]
        }]
        doc["dependencies"][0]["dependsOn"].append("nested-ref")
        report = analyze(doc, now=NOW)
        self.assertEqual(report["summary"]["component_count"], 3)
        self.assertIn("nested-ref", {x["bom_ref"] for x in report["components"]})

    def test_cyclonedx_metadata_root_component_is_included(self):
        doc = self.cdx()
        doc["metadata"]["component"] = {
            "type": "application", "bom-ref": "root-app", "name": "demo-app",
            "version": "5.0", "purl": "pkg:generic/demo-app@5.0",
            "hashes": [{"alg": "SHA-256", "content": "d" * 64}],
            "licenses": [{"license": {"id": "MIT"}}]
        }
        report = analyze(doc, now=NOW)
        self.assertEqual(report["summary"]["component_count"], 3)
        self.assertIn("root-app", {x["bom_ref"] for x in report["components"]})

    def test_missing_sbom_metadata_is_reported(self):
        report = analyze(self.cdx(), now=NOW)
        titles = {f["title"] for f in report["findings"]}
        self.assertIn("Component has no package URL", titles)
        self.assertIn("Component has no supported strong cryptographic hash", titles)
        self.assertIn("Component has no declared license", titles)

    def test_exact_local_advisory_match_only(self):
        feed = {"advisories": [{"id": "ADV-1", "purl": "pkg:pypi/demo@1.2.3",
                                "affected_versions": ["1.2.3"], "severity": "high"}]}
        report = analyze(self.cdx(), feed, now=NOW)
        matches = [f for f in report["findings"] if f["category"] == "known_vulnerability"]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["severity"], "high")

    def test_nonmatching_version_is_not_flagged(self):
        feed = {"advisories": [{"id": "ADV-1", "purl": "pkg:pypi/demo@1.2.3",
                                "affected_versions": ["1.2.2"], "severity": "critical"}]}
        report = analyze(self.cdx(), feed, now=NOW)
        self.assertFalse(any(f["category"] == "known_vulnerability" for f in report["findings"]))

    def test_unknown_dependency_reference_fails_closed(self):
        doc = self.cdx()
        doc["dependencies"][0]["dependsOn"] = ["missing-ref"]
        with self.assertRaises(ValueError):
            analyze(doc, now=NOW)

    def test_duplicate_component_refs_rejected(self):
        doc = self.cdx()
        doc["components"][1]["bom-ref"] = "pkg-a"
        with self.assertRaises(ValueError):
            analyze(doc, now=NOW)

    def test_malformed_hash_rejected(self):
        doc = self.cdx()
        doc["components"][0]["hashes"][0]["content"] = "not-a-hash"
        with self.assertRaises(ValueError):
            normalize_sbom(doc)

    def test_spdx_23_supported(self):
        doc = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT",
               "name": "fixture", "dataLicense": "CC0-1.0",
               "packages": [{"name": "demo", "SPDXID": "SPDXRef-Package",
                             "versionInfo": "1.2.3",
                             "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER",
                                               "referenceType": "purl",
                                               "referenceLocator": "pkg:pypi/demo@1.2.3"}],
                             "checksums": [{"algorithm": "SHA256",
                                            "checksumValue": "b" * 64}],
                             "licenseConcluded": "MIT"}],
               "relationships": []}
        report = analyze(doc, now=NOW)
        self.assertEqual(report["sbom_formats"], ["SPDX 2.3"])
        self.assertEqual(report["summary"]["component_count"], 1)

    def test_advisory_duplicate_key_and_invalid_severity(self):
        feed = {"advisories": [{"id": "ADV", "purl": "pkg:pypi/demo@1.2.3",
                                "affected_versions": ["1.2.3"], "severity": "impossible"}]}
        with self.assertRaises(ValueError):
            validate_advisories(feed)

    def test_naive_clock_rejected(self):
        with self.assertRaises(ValueError):
            analyze(self.cdx(), now=datetime(2026, 12, 12, 12, 0))


if __name__ == "__main__":
    unittest.main()
