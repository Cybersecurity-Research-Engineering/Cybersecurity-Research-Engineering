"""Exact-match, fail-closed authorization scope checks."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from . import _text, validate_authorization_scope


def scope_allows(scope: Any, *, target: str, test_class: str,
                 now: datetime | None = None) -> bool:
    """Check one exact target and test class; never expand wildcards or subdomains.

    This validates the scope document but does not prove the approver's authority,
    resolve DNS, validate IPs, enforce redirects, or apply runtime rate limits.
    Callers must re-check every destination immediately before network activity.
    """
    validate_authorization_scope(scope, now=now)
    _text(target, "target", 2048)
    _text(test_class, "test_class", 128)
    if target in scope["excluded_targets"]:
        return False
    return target in scope["allowed_targets"] and test_class in scope["permitted_tests"]
