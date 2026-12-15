"""Deterministic, bounded redaction for evidence captured from untrusted sources.

This is a defense-in-depth filter, not a guarantee that arbitrary sensitive data
has been identified. Callers must still minimize and review collected content.
"""
from __future__ import annotations

import re
from typing import Any

REDACTED = "[REDACTED]"
MAX_DEPTH = 32
MAX_ITEMS = 10_000
_SECRET_KEYS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "password", "passwd", "secret", "client_secret", "clientsecret",
    "access_token", "refresh_token", "id_token", "api_key", "apikey",
    "private_key", "privatekey", "secret_key", "secretkey", "access_key", "accesskey",
    "credential", "credentials", "session", "session_id", "sessionid",
    "token", "auth_token", "oauth_token", "client_assertion",
}
_BEARER = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b")
_PEM = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
    r"[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
)
_URL_USERINFO = re.compile(r"(?i)(://[^/@\s:]+:)[^/@\s]+(@)")
_QUERY_SECRET = re.compile(
    r"(?i)([?&](?:token|access_token|refresh_token|id_token|api_key|apikey|"
    r"client_secret|oauth_token|auth_token|session|session_id|password|secret|"
    r"client_assertion)=)[^&#\s]+"
)
_INLINE_SECRET = re.compile(
    r"""(?i)(\b(?:password|passwd|secret|secret_key|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|auth[_-]?token|oauth[_-]?token|client[_-]?secret|"
    r"id[_-]?token|session[_-]?id|client[_-]?assertion|private[_-]?key)\s*[:=]\s*)"""
    r"""(["']?)[^\s,;}"']+"""
)


class RedactionError(ValueError):
    """Raised when untrusted evidence exceeds redaction resource limits."""


def _sensitive_key(key: str) -> bool:
    normalized = key.strip().lower().replace("-", "_")
    return (
        normalized in _SECRET_KEYS
        or normalized.endswith((
            "_password", "_secret", "_token", "_api_key", "_private_key",
            "_session_id", "_client_assertion",
        ))
    )


def _redact_string(value: str) -> tuple[str, bool]:
    updated = _BEARER.sub(lambda match: match.group(1) + " " + REDACTED, value)
    updated = _JWT.sub(REDACTED, updated)
    updated = _PEM.sub(REDACTED, updated)
    updated = _QUERY_SECRET.sub(lambda match: match.group(1) + REDACTED, updated)
    updated = _URL_USERINFO.sub(lambda match: match.group(1) + REDACTED + match.group(2), updated)
    updated = _INLINE_SECRET.sub(
        lambda match: match.group(1) + match.group(2) + REDACTED,
        updated,
    )
    return updated, updated != value


def redact_sensitive(value: Any) -> tuple[Any, bool]:
    """Return a detached JSON-compatible value with known secret fields/patterns masked."""
    budget = [0]
    changed = [False]

    def visit(item: Any, depth: int) -> Any:
        if depth > MAX_DEPTH:
            raise RedactionError(f"evidence nesting exceeds {MAX_DEPTH}")
        budget[0] += 1
        if budget[0] > MAX_ITEMS:
            raise RedactionError(f"evidence exceeds {MAX_ITEMS} values")
        if isinstance(item, dict):
            result = {}
            for key, child in item.items():
                if not isinstance(key, str):
                    raise RedactionError("evidence object keys must be strings")
                if _sensitive_key(key):
                    result[key] = REDACTED
                    changed[0] = True
                else:
                    result[key] = visit(child, depth + 1)
            return result
        if isinstance(item, list):
            return [visit(child, depth + 1) for child in item]
        if isinstance(item, str):
            result, did_change = _redact_string(item)
            changed[0] = changed[0] or did_change
            return result
        if item is None or isinstance(item, (bool, int, float)):
            return item
        raise RedactionError(f"unsupported evidence value type: {type(item).__name__}")

    return visit(value, 0), changed[0]
