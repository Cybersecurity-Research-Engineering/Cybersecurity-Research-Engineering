import copy
import unittest
from datetime import datetime, timezone

from core_security_sdk import (
    ContractError, create_audit_event, create_evidence, strict_json_loads,
    validate_asset, validate_authorization_scope, validate_finding,
    verify_audit_chain, verify_evidence, validate_audit_event, validate_evidence,
)

NOW = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)

class ContractTests(unittest.TestCase):
    def asset(self):
        return {"schema_version":"1.0", "asset_id":"asset:1", "asset_type":"host",
                "locator":"host.example", "observed_at":"2026-12-12T12:00:00Z", "source":"fixture"}

    def finding(self):
        return {"schema_version":"1.0", "finding_id":"finding:1", "source_tool":"fixture",
                "asset_id":"asset:1", "observed_at":"2026-12-12T12:00:00Z", "title":"Weak policy",
                "category":"configuration", "severity":"high", "confidence":"medium",
                "status":"observed", "evidence":["evidence:1"]}

    def scope(self):
        return {"schema_version":"1.0", "engagement_id":"engagement:1", "authorized":True,
                "approval_ref":"approval-123", "not_before":"2026-12-12T11:00:00Z",
                "expires_at":"2026-12-12T13:00:00Z", "allowed_targets":["app.example"],
                "excluded_targets":[], "permitted_tests":["http_headers"],
                "max_requests_per_second":2, "max_concurrency":1}

    def test_asset_validates(self):
        item = self.asset()
        self.assertEqual(validate_asset(item), item)

    def test_asset_requires_timezone(self):
        item=self.asset(); item["observed_at"]="2026-12-12T12:00:00"
        with self.assertRaises(ContractError): validate_asset(item)

    def test_finding_separates_severity_and_confidence(self):
        self.assertEqual(validate_finding(self.finding())["confidence"], "medium")

    def test_finding_rejects_invalid_severity(self):
        item=self.finding(); item["severity"]="catastrophic"
        with self.assertRaises(ContractError): validate_finding(item)

    def test_strict_json_rejects_duplicate_keys(self):
        with self.assertRaises(ContractError): strict_json_loads('{"a":1,"a":2}')

    def test_strict_json_rejects_nan(self):
        with self.assertRaises(ContractError): strict_json_loads('{"a":NaN}')

    def test_scope_validates_with_injected_clock(self):
        self.assertTrue(validate_authorization_scope(self.scope(), now=NOW)["authorized"])

    def test_scope_fails_closed_when_not_authorized(self):
        item=self.scope(); item["authorized"]=False
        with self.assertRaises(ContractError): validate_authorization_scope(item, now=NOW)

    def test_scope_rejects_expired_or_not_yet_valid(self):
        item=self.scope(); item["expires_at"]="2026-12-12T12:00:00Z"
        with self.assertRaises(ContractError): validate_authorization_scope(item, now=NOW)

    def test_scope_rejects_boolean_rate(self):
        item=self.scope(); item["max_concurrency"]=True
        with self.assertRaises(ContractError): validate_authorization_scope(item, now=NOW)

    def test_evidence_digest_verifies_and_detects_tampering(self):
        data=b"safe fixture evidence"
        evidence=create_evidence(evidence_id="evidence:1", media_type="text/plain", content=data,
            collected_at="2026-12-12T12:00:00Z", collector="test", source_asset_id="asset:1",
            storage_ref="evidence://fixture/1", redacted=True)
        self.assertTrue(verify_evidence(evidence, data))
        self.assertFalse(verify_evidence(evidence, data+b"tampered"))


    def test_evidence_contract_rejects_unknown_fields_and_bad_size(self):
        evidence = create_evidence(evidence_id="evidence:2", media_type="text/plain",
            content=b"x", collected_at="2026-12-12T12:00:00Z", collector="test",
            source_asset_id="asset:1", storage_ref="evidence://fixture/2", redacted=False)
        validate_evidence(evidence)
        evidence["unexpected"] = True
        with self.assertRaises(ContractError): validate_evidence(evidence)
        evidence.pop("unexpected")
        evidence["size_bytes"] = True
        with self.assertRaises(ContractError): validate_evidence(evidence)

    def test_audit_event_validator_recomputes_hash(self):
        event = create_audit_event(event_id="event:validation", actor="operator",
            action="inspect", target="asset:1", occurred_at="2026-12-12T12:00:00Z",
            outcome="success")
        self.assertEqual(validate_audit_event(event), event)
        event["outcome"] = "tampered"
        with self.assertRaises(ContractError): validate_audit_event(event)

    def test_strict_json_rejects_invalid_unicode_and_bad_limit(self):
        with self.assertRaises(ContractError): strict_json_loads(chr(0xD800))
        with self.assertRaises(ContractError): strict_json_loads("{}", max_bytes=True)

    def test_asset_rejects_unknown_fields(self):
        item = self.asset()
        item["extra"] = "not-in-contract"
        with self.assertRaises(ContractError): validate_asset(item)

    def test_audit_chain_detects_mutation_and_reordering(self):
        first=create_audit_event(event_id="event:1", actor="operator", action="inspect",
            target="asset:1", occurred_at="2026-12-12T12:00:00Z", outcome="success")
        second=create_audit_event(event_id="event:2", actor="operator", action="export",
            target="asset:1", occurred_at="2026-12-12T12:01:00Z", outcome="success",
            previous_hash=first["event_hash"])
        self.assertTrue(verify_audit_chain([first, second]))
        changed=copy.deepcopy(second); changed["outcome"]="failed"
        self.assertFalse(verify_audit_chain([first, changed]))
        self.assertFalse(verify_audit_chain([second, first]))

    def test_strict_json_rejects_overflowing_float(self):
        with self.assertRaisesRegex(ContractError, "non-finite JSON number"):
            strict_json_loads('{"n":1e400}')

    def test_strict_json_rejects_lone_surrogates_in_values_and_keys(self):
        for raw in ('"\\ud800"', '{"\\ud800":1}'):
            with self.subTest(raw=raw), self.assertRaisesRegex(ContractError, "invalid Unicode"):
                strict_json_loads(raw)

    def test_strict_json_rejects_invalid_utf8_bytes(self):
        with self.assertRaises(ContractError):
            strict_json_loads(b'{"value":"\\xff"}')

    def test_strict_json_rejects_excessive_nesting(self):
        raw = "[" * 2000 + "0" + "]" * 2000
        with self.assertRaises(ContractError):
            strict_json_loads(raw)

if __name__ == "__main__":
    unittest.main()
