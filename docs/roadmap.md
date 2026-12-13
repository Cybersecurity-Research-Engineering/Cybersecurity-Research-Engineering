# Development Roadmap

This roadmap sequences implementation. Dates are planning estimates, not release promises. A listed product is not implemented or release-ready unless its maturity status and evidence say so.

## Phase 0 — Ecosystem foundation
- [x] Establish central repository, mission and divisions.
- [x] Define shared contract concepts and Linux-first support policy.
- [x] Establish security, authorization and contribution policies.
- [x] Create the initial SDK, schemas and prototype tool foundations.
- [ ] Complete dependency, secret-scanning and repository-template baselines.
- [ ] Complete independent security review tracked by the ecosystem issue.

## Phase 1 — Flagship assurance products
Build these two products first, as approved in docs/architecture/consolidated-product-portfolio.md.

1. **Evidence & Assurance Platform (EvidenceLedger core):** implement evidence registry, provenance, redaction, digest verification, finding/remediation lifecycle, declarative offline replay, configuration comparison and security-claim evaluation. Product specification: docs/specifications/evidence-assurance-platform.md.
2. **Workflow Authorization Engine (AuthPath core):** implement versioned workflow/policy models, deterministic authorization evaluation, workflow invariants, bounded delegation, synthetic AI-agent tool traces, test generation and offline trace replay. Product specification: docs/specifications/workflow-authorization-engine.md.
3. Extend shared SDK and schemas only where the two specifications demonstrate a concrete contract requirement. Avoid premature distributed services.
4. Integrate PatchVerify as an evidence producer and connect AuthPath findings to the Evidence & Assurance Platform through versioned contracts.

## Phase 2 — Consolidate existing prototypes
- Reconcile GhostPath and ExposureGraph under the Attack Path Engine without duplicating graph primitives.
- Integrate SurfaceScout, VulnProof and PatchVerify outputs through native adapters and end-to-end CLI fixtures.
- Complete shared contract conformance and evidence redaction/provenance review.
- Validate each tool's epistemic states: potential findings and candidate paths must never be presented as verified compromise.
- Complete Ubuntu LTS, Debian stable, Fedora and Arch Linux coverage, including non-root behavior.

## Phase 3 — Next consolidated products
Prioritize based on demonstrated demand and shared foundations:
- Vulnerability Validation
- Cloud Security
- Discovery
- Threat Intelligence
- Detection Core
- APIContractAudit and SupplyChainHunter specialist integrations

## Phase 4 — Advanced research and operations
- Fuzzing and protocol/parser robustness research.
- Incident Response and Malware Analysis.
- AI Security, keeping agent authorization enforcement in Workflow Authorization Engine.
- Phishing detection and separately authorized resilience simulation.
- Container and wireless security assessment.

## Phase 5 — Integrated platform
- Correlate assets, findings, evidence, incidents and remediation.
- Add RBAC, approval workflows and auditable decision history.
- Add human-approved response actions only where justified.
- Add plugin isolation and compatibility contracts.

## Definition of done
A product is not complete until it has:
- Clear problem statement, specification and threat model.
- Functional implementation without placeholder claims.
- Clean Linux installation and documented supported distributions.
- Unit, integration, security and adversarial-input tests.
- Least-privilege behavior and documented permissions.
- Dependency and secret scanning; SBOM for release artifacts.
- Reproducible examples and operator documentation.
- Independent review of security-sensitive behavior.
- No unresolved critical security issues.
- Versioned release notes and rollback guidance.

## Delivery rules
- Do not start every product simultaneously or create empty repositories in bulk.
- Work on development branches and submit reviewable pull requests.
- Do not merge or release a draft solely because its CI is green.
- Preserve uncertainty: model-derived paths are candidates, advisory matches are not proof of exploitability, and evidence digests do not authenticate their producer.
- Active security testing requires explicit authorization, target scope, exclusions, bounded rates/resources, redirect and DNS/IP boundary enforcement, audit logging and human approval.
- No stealth, persistence, credential theft, destructive exploitation or unauthorized access.
