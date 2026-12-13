# Evidence & Assurance Platform — Product Specification

**Codename:** EvidenceLedger  
**Status:** Research specification; implementation not yet started here  
**Initial posture:** Local-first, read-only, deterministic and evidence-preserving

## Mission
Provide a verifiable lifecycle for security evidence: ingest observations, preserve provenance, verify integrity, evaluate security claims, replay prior verification procedures and establish whether remediation remains effective.

This product consolidates EvidenceLedger, RemediationReplay, ConfigDriftProof, SecurityAssuranceLab and PatchVerify. They are modules behind one evidence and assurance model.

The platform must distinguish observation from verified finding; integrity from authenticity; declared controls from operationally tested controls; remediation action from evidence of effectiveness; and a replayed test from proof that all regressions are absent.

## Primary workflows
1. Ingest bounded, versioned observations and evidence bundles.
2. Validate schemas, provenance, timestamps, asset references and redaction state.
3. Minimize sensitive content, redact supported secret patterns and compute content digests.
4. Link evidence to assets, findings, controls, assessments, remediation events and verification runs.
5. Verify digest consistency, required metadata, source trust policy and evidence freshness.
6. Evaluate security claims against explicit evidence requirements.
7. Replay safe, declarative verification procedures against new snapshots and compare outcomes.
8. Produce traceable reports with evidence references, limitations and unresolved gaps.

## Functional requirements

### Evidence registry
- Stable evidence identifiers and versioned record schemas.
- Explicit digest algorithm; SHA-256 initially.
- Provenance: producer/version, collection and ingestion times, method, source asset, operator/service identity and source reference.
- Local filesystem backend first, behind a storage interface.
- Metadata-only mode where retaining raw content is unsafe.
- Explicit retention/deletion policy; never claim immutable storage unless the backend enforces it.
- Verify missing, changed, malformed and unverifiable evidence separately.

### Sensitive-data handling
- Bounded recursive redaction for recognized credential fields and patterns before persistence/hashing.
- Mark when redaction changed content; digest applies to the redacted representation.
- Never log raw secrets, tokens, cookies or private keys.
- Bound input size, nesting depth, record count and processing time.
- Redaction is defense-in-depth, not a guarantee; unknown sensitive payloads default to metadata-only handling.

### Findings and remediation
- Link findings to evidence and stable asset IDs.
- Explicit states: observed, potential, verified, rejected, inconclusive, remediated and regressed.
- Record remediation actor, time, change reference and expected postcondition.
- Require a new verification observation before marking a finding remediated.
- Preserve history; do not rewrite prior observations.

### Verification replay
- Store versioned declarative manifests, not arbitrary executable scripts by default.
- Manifest includes purpose, inputs, preconditions, execution mode, assertions, resource limits and evidence requirements.
- MVP replay is offline against supplied snapshots and fixtures.
- Later read-only adapters require explicit authorization scope, bounded rate/resource limits, audit logging and human approval.
- Compare outcomes while accounting for software, configuration, environment and test-version changes.
- Results: passed, failed, inconclusive or not comparable. Missing observations never count as a pass.

### Configuration assurance
- Accept normalized configuration snapshots.
- Compute structural differences and map changed fields to versioned controls.
- Distinguish syntactic drift from demonstrated security impact.
- Require explicit mapping or a test before claiming a control was weakened.

### Security-claim assurance
- Claims have scope, owner, validity interval and required evidence.
- Map claims to controls, tests and evidence predicates.
- Evaluate as supported, partially supported, unsupported, stale or inconclusive.
- Explain missing, stale, contradictory or insufficient evidence.
- Do not equate policy documentation or configuration presence with effective operation.

### Integrations
- Consume shared Asset, Finding, Evidence, Event and AuthorizationScope contracts.
- Provide adapters for PatchVerify and future tools.
- Export JSON and Markdown.
- Downstream consumers must be able to inspect the supporting evidence rather than blindly trust a conclusion.

## Initial CLI proposal
- evidence-assurance ingest <bundle>
- evidence-assurance verify <bundle-or-store>
- evidence-assurance findings show <finding-id>
- evidence-assurance replay <manifest> --input <snapshot>
- evidence-assurance config diff <before> <after>
- evidence-assurance assurance evaluate <claim-set> --evidence <bundle>
- evidence-assurance report <assessment-id> --format json|markdown

Names and flags are provisional.

## Core data model
- EvidenceRecord: id, schema version, digest/algorithm, media type, storage reference or metadata-only marker, redaction state, producer/version, collection method, timestamps, asset references, provenance and sensitivity classification.
- FindingRecord: id, source, assets, status, severity, confidence, evidence references, verification method, remediation references and history.
- VerificationManifest: id/version, preconditions, inputs, assertions, execution mode, scope, resource limits and evidence requirements.
- VerificationRun: manifest, target snapshot, environment fingerprint, result, assertion results, evidence references and limitations.
- ControlDefinition: id/version, statement, scope, tests, evidence predicates and freshness policy.
- AssuranceClaim: statement, owner, scope, validity, controls, evaluation and evidence gaps.
- RemediationEvent: finding, change reference, actor, timestamp, expected postconditions and verification runs.

Identifiers are opaque. Timestamps are timezone-aware RFC 3339. Severity and confidence are separate.

## Non-functional requirements
- Python 3.11+ reference implementation initially.
- Deterministic outputs for identical normalized inputs and versions.
- Strict parsing, schema validation and bounded resource consumption.
- No mandatory network, cloud service, database server or LLM.
- Local-first storage, explicit permissions and atomic writes.
- Clear exit codes and machine-readable diagnostics.
- Unit, integration, property-based and adversarial-input tests.
- Dependency and secret scanning, SBOM and reproducible build checks before release.

## Security and trust model
Threats include forged producer metadata, evidence substitution, digest mismatch, truncation/deletion, malicious parser inputs, secret leakage, stale snapshots, clock skew, compromised adapters and misleading claims.

Treat imported data as untrusted. A digest alone does not authenticate a producer. Hash chains need externally trusted checkpoints to detect full-chain rewriting or truncation. Signing/key management is out of MVP. No automatic remediation or arbitrary command execution. Every report records limitations and provenance.

## MVP acceptance criteria
1. Ingest valid versioned bundles and reject malformed/oversized inputs.
2. Redact supported secret patterns before persistence and prove tests/logs do not leak raw values.
3. Detect digest mismatch and missing evidence references.
4. Preserve finding history; do not mark remediated without new verification.
5. Replay declarative offline manifests deterministically.
6. Compare configuration snapshots without inferring impact absent a control mapping.
7. Evaluate claims with explicit evidence references and gaps.
8. Emit contracts accepted by current schema/SDK conformance tests.
9. Pass Python 3.11–3.13 CI, non-root and adversarial-input tests.
10. Document limitations, data handling, threat model and reproducible examples.

## Research and novelty validation
Potential contribution: a unified machine-verifiable lifecycle linking security claims, source evidence, verification procedures, remediation changes and replay outcomes. This is a hypothesis, not a first-of-kind claim. Compare with GRC evidence platforms, vulnerability management, continuous control monitoring, forensics chain-of-custody, policy-as-code and test automation. Define measurable gaps and comparative experiments.

## Out of scope for MVP
Automatic patching/configuration changes; unrestricted remote execution; claims of legally admissible or tamper-proof storage; automatic certification; mandatory AI; secret storage or credential use; production-readiness before independent review.
