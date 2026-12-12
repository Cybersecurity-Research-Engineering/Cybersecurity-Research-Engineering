import unittest
from datetime import datetime, timezone

from core_security_sdk import ContractError
from core_security_sdk.policy import scope_allows

NOW = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)


class ScopePolicyTests(unittest.TestCase):
    def scope(self):
        return {
            "schema_version": "1.0", "engagement_id": "engagement:1",
            "authorized": True, "approval_ref": "approval-123",
            "not_before": "2026-12-12T11:00:00Z", "expires_at": "2026-12-12T13:00:00Z",
            "allowed_targets": ["app.example"], "excluded_targets": [],
            "permitted_tests": ["http_headers"], "max_requests_per_second": 2,
            "max_concurrency": 1,
        }

    def test_exact_allowed_target_and_test(self):
        self.assertTrue(scope_allows(self.scope(), target="app.example",
                                     test_class="http_headers", now=NOW))

    def test_no_subdomain_or_wildcard_expansion(self):
        self.assertFalse(scope_allows(self.scope(), target="sub.app.example",
                                      test_class="http_headers", now=NOW))

    def test_unpermitted_test_is_denied(self):
        self.assertFalse(scope_allows(self.scope(), target="app.example",
                                      test_class="port_scan", now=NOW))

    def test_explicit_exclusion_takes_precedence(self):
        scope = self.scope()
        scope["excluded_targets"] = ["app.example"]
        self.assertFalse(scope_allows(scope, target="app.example",
                                      test_class="http_headers", now=NOW))

    def test_invalid_scope_fails_closed(self):
        scope = self.scope()
        scope["authorized"] = False
        with self.assertRaises(ContractError):
            scope_allows(scope, target="app.example", test_class="http_headers", now=NOW)


if __name__ == "__main__":
    unittest.main()
