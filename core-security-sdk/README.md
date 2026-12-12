# Core Security SDK — prototype 0.1.0

A dependency-free Python reference implementation for shared ecosystem contracts. It provides bounded strict JSON parsing, deterministic JSON serialization, basic Asset and Finding validation, Evidence SHA-256 integrity records, explicit AuthorizationScope validation with exact-match fail-closed target/test checks, and hash-linked audit events.

## Quick start

```python
from core_security_sdk import validate_finding, create_evidence, verify_evidence

finding = validate_finding(record_from_tool)
evidence = create_evidence(
    evidence_id="evidence:001", media_type="text/plain", content=b"captured output",
    collected_at="2026-12-12T12:00:00Z", collector="my-tool/0.1",
    source_asset_id="asset:001", storage_ref="evidence://case/001", redacted=True,
)
assert verify_evidence(evidence, b"captured output")
```

## Security semantics and limitations

- A valid AuthorizationScope is a syntactically valid, time-valid declaration; it is **not** proof that the approver had authority, and it does not authorize or execute an operation. The SDK exact-match helper rejects unlisted targets, excluded targets, and unpermitted test classes, but callers must still enforce revocation, operator identity, resolved-IP/redirect boundaries, and runtime rate/concurrency limits immediately before each action.
- Evidence hashes provide integrity checking only when the expected digest is trusted. They do not provide confidentiality, authenticity, secure storage, retention, or chain-of-custody by themselves.
- Hash-linked audit events are tamper-evident only relative to a trusted checkpoint. They are not append-only storage and do not prevent truncation, deletion, or a privileged attacker from rewriting the entire chain.
- Asset/Finding validation is intentionally minimal and versioned. It is not yet a complete JSON Schema implementation or a replacement for domain-specific validation.
- Never put secrets, raw credentials, session cookies, or unredacted personal data in `details`, evidence metadata, or logs.
- Python 3.11+, standard library only. Prototype; not a stable release or independently security-reviewed SDK.

## Tests

```bash
python -m unittest discover -s tests -v
```
