# Core Security SDK — prototype 0.1.0

Dependency-free Python reference implementation for the ecosystem's shared contracts.

## Capabilities
- Bounded strict JSON parsing; duplicate object keys and non-finite numbers are rejected.
- Asset, Finding, Evidence Metadata, Authorization Scope and Audit Event runtime validators.
- Stable cross-tool Asset ID derivation from the exact normalized locator.
- Evidence SHA-256 integrity records and verification.
- Exact-match authorization target/test checks with explicit exclusion precedence.
- Hash-linked audit events and tamper detection.
- Observation adapters that emit shared records and include the evidence payloads needed to verify report-local digests.
- Bounded, recursive redaction of common credential fields and patterns before evidence hashing; evidence metadata records whether redaction occurred.
- Conflicting asset types for the same stable locator are rejected instead of silently deduplicated.\n- Cross-tool conformance fixtures cover normalized observation shapes for SurfaceScout, VulnProof, ExposureGraph, PatchVerify and GhostPath, including stable shared asset identity and evidence digest verification.

## Security semantics and limitations
- A valid AuthorizationScope is a syntactically valid, time-valid declaration; it does not prove approver authority and does not authorize or execute an operation. Callers must still enforce identity, revocation, DNS/IP and redirect boundaries, and runtime rate/concurrency limits.
- Evidence hashes provide integrity checking only when the expected digest is trusted. Evidence metadata does not provide confidentiality, authenticity, secure storage or retention by itself.
- Hash-linked audit events are tamper-evident only relative to a trusted checkpoint. They do not prevent deletion, truncation or rewriting of the full chain.
- The current Python event hash uses deterministic Python JSON serialization. It is not yet a cross-language canonicalization standard. Other languages must not recompute or rely on it until a separately reviewed canonicalization profile and test vectors are published.
- Runtime validators and JSON Schema fixtures are tested separately; schema compatibility tests currently use Python jsonschema and Node.js Ajv. `native_tool_adapters.py` now provides strict adapters for the native JSON report shapes emitted by SurfaceScout, VulnProof, ExposureGraph, PatchVerify and GhostPath. Tests feed each native report shape through its adapter and the shared Asset/Finding/Evidence bundle builder. These tests validate report-shape interoperability; they do not yet launch the five CLI programs as subprocesses or prove distribution-level integration.
- Redaction is defense-in-depth, not a guarantee. Callers must minimize and review collected content; never intentionally pass secrets, raw credentials, session cookies or unredacted personal data to evidence adapters.
- Redaction is performed before evidence payload serialization and hashing. The adapter returns only the redacted payload; it does not retain the original source observation.
- Python 3.11+, standard library only. Prototype; not a stable release or independently security-reviewed SDK.

## Tests
```bash
PYTHONPATH=python python -m unittest discover -s python/tests -v
```
