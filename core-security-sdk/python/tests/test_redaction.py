import unittest

from core_security_sdk.adapters import bundle_from_observations
from core_security_sdk.redaction import REDACTED, RedactionError, redact_sensitive


class RedactionTests(unittest.TestCase):
    def test_redacts_sensitive_keys_recursively_without_mutating_input(self):
        source = {
            "locator": "host.example",
            "headers": {"Authorization": "Bearer abcdefghijklmnop", "X-Request-ID": "safe"},
            "nested": [{"api_key": "secret-value"}],
        }
        result, changed = redact_sensitive(source)
        self.assertTrue(changed)
        self.assertEqual(result["headers"]["Authorization"], REDACTED)
        self.assertEqual(result["nested"][0]["api_key"], REDACTED)
        self.assertEqual(source["headers"]["Authorization"], "Bearer abcdefghijklmnop")

    def test_redacts_common_secret_patterns_in_text(self):
        text = "Authorization: Bearer abcdefghijklmnop and query ?api_key=supersecret"
        result, changed = redact_sensitive(text)
        self.assertTrue(changed)
        self.assertNotIn("abcdefghijklmnop", result)
        self.assertNotIn("supersecret", result)

    def test_redacts_inline_secret_assignments(self):
        result, changed = redact_sensitive("password=hunter2 api-key:supersecret")
        self.assertTrue(changed)
        self.assertNotIn("hunter2", result)
        self.assertNotIn("supersecret", result)

    def test_redacts_jwt_and_private_key_blocks(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signaturePart123"
        pem = "-----BEGIN PRIVATE KEY-----\nprivate-material\n-----END PRIVATE KEY-----"
        result, changed = redact_sensitive({"jwt": jwt, "pem": pem})
        self.assertTrue(changed)
        self.assertNotIn(jwt, result["jwt"])
        self.assertNotIn("private-material", result["pem"])

    def test_rejects_excessive_nesting_and_item_count(self):
        nested = 0
        for _ in range(34):
            nested = [nested]
        with self.assertRaises(RedactionError):
            redact_sensitive(nested)
        with self.assertRaises(RedactionError):
            redact_sensitive(list(range(10_001)))

    def test_adapter_marks_evidence_redacted_and_does_not_store_secret(self):
        bundle = bundle_from_observations("SurfaceScout", [{
            "locator": "host.example",
            "asset_type": "host",
            "title": "Observed host",
            "metadata": {"api_key": "do-not-store-this"},
        }], observed_at="2026-12-13T10:00:00Z")
        self.assertTrue(bundle["evidence"][0]["redacted"])
        payload = bundle["evidence_payloads"][0]["content"]
        self.assertNotIn("do-not-store-this", payload)
        self.assertIn(REDACTED, payload)

    def test_adapter_rejects_conflicting_asset_type_for_same_locator(self):
        with self.assertRaises(ValueError):
            bundle_from_observations("test", [
                {"locator": "same.example", "asset_type": "host"},
                {"locator": "same.example", "asset_type": "service"},
            ], observed_at="2026-12-13T10:00:00Z")


if __name__ == "__main__":
    unittest.main()


    def test_redacts_session_and_client_assertion_query_parameters(self):
        value = "https://api.example.test/callback?session_id=session-secret&client_assertion=assertion-secret"
        result, changed = redact_sensitive(value)
        self.assertTrue(changed)
        self.assertNotIn("session-secret", result)
        self.assertNotIn("assertion-secret", result)

    def test_redacts_encrypted_private_key_blocks_and_inline_session_fields(self):
        pem = (
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
            "encrypted-private-material\n"
            "-----END ENCRYPTED PRIVATE KEY-----"
        )
        result, changed = redact_sensitive({
            "note": "session_id=session-secret",
            "key": pem,
        })
        self.assertTrue(changed)
        self.assertNotIn("session-secret", result["note"])
        self.assertNotIn("encrypted-private-material", result["key"])
