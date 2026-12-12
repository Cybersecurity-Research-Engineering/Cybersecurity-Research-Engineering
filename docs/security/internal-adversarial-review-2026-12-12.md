# Internal Adversarial Security Review — 2026-12-12

**Repository:** `abeezfaulad/Cybersecurity-Research-Engineering`  
**Reviewed baseline:** `e3b84f125ec7662f7dd277cbacff1aa4452c6c5d72193bc3bdd2afac1f050106`  
**Review type:** Internal static/adversarial review  
**Independence:** Not independent; author-assisted review  
**Verdict:** NOT PRODUCTION READY

This document records an internal review of the shared schemas, Python SDK, adapters, existing prototype integration and SupplyChainHunter. It is not a penetration test, formal verification, certification or independent third-party audit. Findings must be retested against the exact commit after remediation.

## Scope and method

Reviewed:
- `schemas/v1/*.schema.json` and compatibility fixtures/harnesses.
- `core-security-sdk/python/core_security_sdk/`.
- `prototypes/supply-chain-hunter/`.
- Existing vulnerability-hunting tools and their `--contracts` paths.
- CI workflow and documented safety boundaries.

Method: manual source review, adversarial input-path analysis, inspection of tests and CI history. No public target was scanned, no exploit was run, and no real customer data was processed.

## Findings

### CRE-REV-01 — Audit hash is not a cross-language canonicalization contract

**Severity:** High for cross-language audit consumers; Medium for current Python-only prototype  
**Status:** Open / documented limitation

The Python SDK computes event hashes using its own deterministic `json.dumps(sort_keys=True)` representation. The JSON Schema defines the hash field shape but does not define the exact byte serialization, number model, Unicode ordering or canonicalization profile. Different language implementations can therefore compute different hashes for semantically identical JSON. Hash chaining also does not prevent truncation or full-chain rewriting without a trusted external checkpoint.

**Required remediation**
- Adopt a reviewed canonicalization standard such as RFC 8785 JCS, or a narrowly specified equivalent with test vectors.
- Add cross-language canonical byte/hash vectors.
- Anchor signed checkpoints outside the mutable event store.
- Until then, do not claim cross-language audit-hash verification or immutable audit logs.

### CRE-REV-02 — Authorization validation is not a complete execution policy

**Severity:** High before any active testing feature  
**Status:** Open / partially mitigated by explicit limitations

The SDK validates scope structure, time window, exact target and test class. It does not establish approver authority, operator identity, approval revocation, resolved-IP boundaries, DNS rebinding protection, redirect revalidation, or runtime rate/concurrency enforcement. SurfaceScout's current active behavior is limited to DNS resolution; no general active scanner is authorized by this contract.

**Required remediation**
- Add authenticated approval provenance and revocation checks.
- Enforce target policy immediately before every request and after every redirect.
- Resolve and pin destinations; block private, loopback, link-local and metadata-service ranges unless explicitly approved.
- Add runtime request/concurrency budgets and durable audit events.
- Keep active modes disabled until these controls are independently reviewed.

### CRE-REV-03 — SBOM and PURL handling is deliberately partial

**Severity:** Medium  
**Status:** Open

SupplyChainHunter accepts CycloneDX JSON 1.4–1.6 and SPDX JSON 2.3, but it is a purpose-built subset parser, not a complete implementation of either specification. PURL validation is currently a conservative syntax regex, not the official Package URL parser. Other SBOM formats and some specification features are not supported.

**Required remediation**
- Add official specification fixtures and negative conformance cases.
- Use a maintained Package URL parser and test namespace, qualifier, subpath, percent-encoding and normalization behavior.
- Fail closed on unsupported structures rather than silently treating them as complete coverage.
- Publish a precise support matrix.

### CRE-REV-04 — Advisory matching is exact-string only

**Severity:** Medium  
**Status:** Open / limitation is disclosed

The local advisory feed is matched by exact PURL string and exact version string. Version ranges, ecosystem-native version semantics, distro epochs/releases, vendor backports, aliases and reachability are not resolved. A match is not proof of exploitability; a non-match is not proof of safety.

**Required remediation**
- Add OSV-compatible affected ranges and ecosystem-specific version evaluators.
- Add distro vendor advisory/backport mapping and provenance.
- Preserve match explanations and confidence; unknown must remain unknown.
- Add regression fixtures for range boundaries and version edge cases.

### CRE-REV-05 — Evidence integrity is not evidence authenticity or custody

**Severity:** Medium  
**Status:** Open / partially mitigated

Evidence payloads are included in generated reports so report-local SHA-256 digests can be recomputed. This does not provide authenticated collection, encrypted storage, retention, access control, trusted timestamps, signatures or an immutable chain of custody. Adapter callers must redact data before evidence generation.

**Required remediation**
- Add explicit redaction hooks and secret-pattern tests before any persistent export.
- Design an encrypted evidence store with immutable object IDs, access control and retention policy.
- Sign collection manifests and anchor audit checkpoints.
- Never treat a report-local digest as proof of source authenticity.

### CRE-REV-06 — Cross-language and platform coverage remains incomplete

**Severity:** Medium  
**Status:** Partially mitigated; open

The same valid/invalid schema fixture corpus and generated tool reports are tested with Python `jsonschema` and Node.js Ajv. The current CI validates 2,504 generated shared-contract records across nine tool reports in both runtimes and exercises Python 3.11–3.13. This is meaningful differential coverage but not a broad platform/language matrix. There is no Rust/Go conformance implementation, no property-based/fuzz testing, and no CI matrix across Ubuntu, Debian, Fedora and Arch Linux.

**Required remediation**
- Add Rust and/or Go schema conformance harnesses.
- Add Rust/Go implementations and cross-runtime audit-hash vectors; generated-record validation is now covered in Python and Node.
- Add fuzz/property testing for parsers, schema validators and malformed nested structures.
- Add distro container/VM compatibility jobs and non-root/permission tests.

### CRE-REV-07 — Stable asset identity requires canonical locator rules

**Severity:** Medium  
**Status:** Open

The SDK derives an Asset ID from the exact locator string after trimming surrounding whitespace. Equivalent package or host locators that differ in case, percent-encoding, PURL qualifiers or ecosystem spelling can produce different IDs. Cross-tool correlation therefore works only when tools provide the same canonical locator.

**Required remediation**
- Define per-asset-type canonicalization rules.
- Use standards-compliant PURL normalization for package assets and IDNA/host normalization for DNS assets.
- Add cross-tool identity fixtures and collision tests.
- Do not silently lowercase case-sensitive identifiers.

### CRE-REV-08 — Tool adapters are an initial bridge, not full platform integration

**Severity:** Medium  
**Status:** Partially implemented; generated report conformance added

The existing tools can emit shared records through `--contracts`, and SupplyChainHunter emits them by default. Generated common records are validated against the published schemas in Python and Node CI. Tools still retain tool-specific report structures, and the common SDK is not yet a central event/evidence service. There is no shared persistence, cross-tool correlation engine or unified lifecycle.

**Required remediation**
- Keep generated output schema validation enabled for every CLI and add integration tests that correlate identical assets across different tool reports.
- Introduce shared CLI/report envelope and compatibility version negotiation.
- Add integration tests that correlate the same asset across tools.
- Add signed evidence references and a central store only after the evidence design is reviewed.

### CRE-REV-09 — Static security checks can be over-interpreted

**Severity:** Medium  
**Status:** Documented limitation

HeaderCheck uses heuristics rather than a full CSP parser or browser behavior model. APIContractAudit checks a subset of OpenAPI security declarations and does not validate deployed authorization enforcement. PatchVerify uses exact package version strings. These are useful triage signals, not definitive security verdicts.

**Required remediation**
- Add standards-conformant parsers and official fixtures.
- Keep static findings distinct from verified runtime findings.
- Attach explicit confidence, coverage and limitations to all exported findings.

## Positive controls observed

- Red Team prototype operations are scoped or offline; the new supply-chain and web/API audit tools make no network requests.
- SurfaceScout has exact supplied-host handling and an offline `--validate-only` path.
- Inputs have explicit size bounds in the principal parsers.
- Evidence hashes are verified, audit-chain tampering is detected, and unsupported scope tests fail closed.
- Shared schema fixtures are checked in two independent validator implementations.
- The CI workflow uses read-only repository permissions and pinned checkout/Python setup action SHAs.
- No automated remediation or exploit execution was introduced.

## Release decision

**Do not label this ecosystem, SDK or tools production-ready.**  
The independent third-party review tracked in [Issue #7](https://github.com/abeezfaulad/Cybersecurity-Research-Engineering/issues/7) remains mandatory. CRE-REV-01, CRE-REV-02 and CRE-REV-05 are blockers for cross-language audit assurance, active Red Team operations and production evidence handling respectively. The remaining findings require remediation or documented risk acceptance before stable releases.

## Retest record

- Reviewed baseline: `e3b84f125ec7662f7dd277cbacff1aa4452c6c5d72193bc3bdd2afac1f050106`.
- CI run: [48947285166](https://github.com/abeezfaulad/Cybersecurity-Research-Engineering/actions/runs/48947285166) — passed on Python 3.11, 3.12 and 3.13.
- Per Python version: 23 existing-tool tests, 25 SDK tests, 3 schema fixture tests and 12 SupplyChainHunter tests passed.
- Generated report conformance: Python/jsonschema validated 2,504 shared-contract records across nine reports; Node/Ajv validated the same generated reports and valid/invalid fixtures. Evidence SHA-256 payloads were verified in both runtimes.

The passing CI run validates the listed tests only. It does not close the findings above or replace an independent third-party review.
