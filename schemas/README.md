# Language-neutral security contracts

This directory contains the normative JSON Schema Draft 2020-12 contracts for the ecosystem.

## Version 1.0 contracts
- `asset.schema.json`
- `finding.schema.json`
- `evidence.schema.json`
- `authorization-scope.schema.json`
- `audit-event.schema.json`

The schemas are the language-neutral interchange contract. Python SDK validation is an ergonomic layer, not a competing definition. Implementations MUST validate against the published schema and MUST NOT silently reinterpret fields.

## Compatibility and evolution
- A change that removes a field, narrows accepted values, changes meaning, or changes identifier semantics is breaking and requires a new major schema version.
- Additive optional fields may be introduced only when consumers are required to ignore unknown optional fields; v1 currently uses `additionalProperties: false`, so adding fields requires coordinated schema revision and explicit compatibility review.
- Do not reuse identifiers or schema versions for incompatible semantics.
- Timestamps are RFC 3339 date-time strings with explicit timezone offsets.
- IDs are opaque stable identifiers; consumers must not infer identity from their text.
- Severity and confidence are separate dimensions.
- Evidence metadata does not contain raw credentials, session cookies, or secret values.

## Security semantics not established by JSON Schema alone
JSON Schema cannot prove approver authority, scope ownership, target resolution safety, redirect containment, rate-limit enforcement, event-chain completeness, evidence authenticity, or that an SBOM describes the artifact actually deployed. Runtime policy and trusted evidence controls remain mandatory.

The current Python audit-event hash uses the Python SDK's deterministic JSON serialization. It is not yet specified as a cross-language canonicalization standard. Cross-language consumers MUST NOT independently recompute or rely on that hash until a separately reviewed canonicalization profile and test vectors are published.

## Conformance tests
The same valid and invalid fixture set and generated reports from all current tools are tested by Python `jsonschema` and Node.js Ajv. The current CI validated 2,502 generated shared-contract records across nine reports, including evidence digest checks. This catches schema/fixture divergence across two independent implementations; it is not a formal proof of every validator's correctness.
