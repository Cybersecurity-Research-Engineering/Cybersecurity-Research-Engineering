# Core Security SDK — prototype 0.1.0

Dependency-free Python reference implementation for shared security-tool contracts.

## Capabilities

- Bounded strict JSON parsing; duplicate object keys and non-finite numbers are rejected.
- Runtime validation for Asset, Finding, Evidence Metadata, Authorization Scope and Audit Event records.
- Stable cross-tool Asset ID derivation from an exact normalized locator.
- Evidence SHA-256 integrity records and verification.
- Exact-match authorization target/test checks with explicit exclusion precedence.
- Hash-linked audit events and tamper detection.
- Observation adapters that emit shared Asset/Finding/Evidence bundles and include the redacted evidence payloads needed to verify report-local digests.
- Bounded recursive redaction of common credential fields and patterns before evidence hashing; metadata records whether redaction occurred.
- Conflicting asset types for the same stable locator are rejected instead of silently deduplicated.

## Native tool adapters

`core_security_sdk.native_tool_adapters` provides strict mappings from the current native JSON report formats emitted by:

- SurfaceScout (offline inventory mode only)
- VulnProof (OSV and legacy advisory matching)
- ExposureGraph (explicit evidence graph)
- PatchVerify (read-only native package verification)
- GhostPath (evidence-backed permission paths)
- HeaderCheck (offline HTTP security-header assessment)
- APIContractAudit (offline OpenAPI security-contract audit)

Each adapter validates the report mode and schema version, verifies required shape and relationship references, and maps observations into the shared bundle builder. The bundle builder applies redaction before evidence serialization and hashing. Unsupported or ambiguous report forms fail closed.

The adapter suite does not accept SurfaceScout's active network-assessment report. A reported authorization identifier or scope hash is not independent proof that a scan was authorized. Active scan results require a separately reviewed attestation/authorization-verification contract before ingestion.

## Security semantics and limitations

- A valid AuthorizationScope is a syntactically valid, time-valid declaration; it does not prove approver authority and does not authorize or execute an operation. Callers must still enforce identity, revocation, DNS/IP and redirect boundaries, and runtime rate/concurrency limits.
- Evidence hashes provide integrity checking only when the expected digest is trusted. Evidence metadata does not provide confidentiality, authenticity, secure storage or retention by itself.
- Hash-linked audit events are tamper-evident only relative to a trusted checkpoint. They do not prevent deletion, truncation or rewriting of the full chain.
- The current Python event hash uses deterministic Python JSON serialization. It is not yet a cross-language canonicalization standard. Other languages must not recompute or rely on it until a separately reviewed canonicalization profile and test vectors are published.
- Native-adapter tests feed representative current report structures through each adapter and the shared Asset/Finding/Evidence bundle builder. They validate schema-level interoperability but do not yet execute all seven tool CLIs as subprocesses, validate signed release artifacts, or prove distribution-level integration.
- Redaction is defense-in-depth, not a guarantee. Callers must minimize and review collected content; never intentionally pass secrets, raw credentials, session cookies or unredacted personal data to evidence adapters.
- Redaction occurs before evidence payload serialization and hashing. The adapter returns only the redacted payload; it does not retain the original source observation.
- Python 3.11+, standard library only for the SDK runtime. Prototype; not a stable release or independently security-reviewed SDK.

## Tests

```bash
PYTHONPATH=python python -m unittest discover -s python/tests -v
```
