# Core Security SDK — prototype 0.1.0

Python reference implementation for the ecosystem's shared contracts. The base validators remain standard-library-only; RFC 8785 support is an explicit optional dependency.

## Capabilities
- Bounded strict JSON parsing; duplicate object keys and non-finite numbers are rejected.
- Asset, Finding, Evidence Metadata, Authorization Scope and Audit Event runtime validators.
- Stable cross-tool Asset ID derivation from the exact normalized locator.
- Evidence SHA-256 integrity records and verification.
- Exact-match authorization target/test checks with explicit exclusion precedence.
- Hash-linked audit events and tamper detection.
- Observation adapters that emit shared records and include the evidence payloads needed to verify report-local digests.

## Security semantics and limitations
- A valid AuthorizationScope is a syntactically valid, time-valid declaration; it does not prove approver authority and does not authorize or execute an operation. Callers must still enforce identity, revocation, DNS/IP and redirect boundaries, and runtime rate/concurrency limits.
- Evidence hashes provide integrity checking only when the expected digest is trusted. Evidence metadata does not provide confidentiality, authenticity, secure storage or retention by itself.
- Hash-linked audit events are tamper-evident only relative to a trusted checkpoint. They do not prevent deletion, truncation or rewriting of the full chain.
- The legacy Python audit-event hash continues to use deterministic Python JSON serialization and is not a cross-language standard. The separate opt-in `core_security_sdk.jcs` API provides RFC 8785 canonical bytes and SHA-256 hashing when the pinned optional `jcs==0.3.0` dependency is installed. It does not silently migrate or verify legacy event hashes.
- Runtime validators and JSON Schema fixtures are tested separately; schema compatibility tests currently use Python jsonschema and Node.js Ajv. More language implementations and generated-record conformance tests remain required.
- Never pass secrets, raw credentials, session cookies or unredacted personal data to evidence adapters.
- Python 3.11+. The base SDK is standard-library-only; the opt-in RFC 8785 module requires the separately pinned `jcs` package. Prototype; not a stable release or independently security-reviewed SDK.

## Opt-in RFC 8785 canonicalization

Run the following from the repository root to install the pinned optional implementation:

```bash
python -m pip install -r schemas/compat/jcs/requirements.txt
```

Then call `core_security_sdk.jcs.canonicalize_jcs(raw_json)` for canonical UTF-8 bytes or `sha256_jcs(raw_json)` for a SHA-256 digest. The API parses strict UTF-8 JSON, rejects duplicate members and non-I-JSON numeric inputs, and does not change legacy audit-event hashes. The Node.js conformance harness uses `canonicalize==5.1.0` and requires Node.js 22 or newer.

## Tests
```bash
PYTHONPATH=python python -m unittest discover -s python/tests -v
```
