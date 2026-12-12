# Development Roadmap

This roadmap sequences implementation; dates are planning estimates, not release promises. Work is accepted only when implementation and evidence satisfy the relevant quality gates.

## Phase 0 — Ecosystem foundation
- [x] Establish central repository and mission README.
- [x] Define architecture and shared contract concepts.
- [x] Define Linux-first support policy.
- [x] Catalogue planned tools and divisions.
- [x] Establish security/authorization and contribution policies.
- [ ] Add versioned JSON Schemas and contract compatibility tests.
- [ ] Add repository templates, CI baselines, dependency and secret scanning.

## Phase 1 — First three repositories
1. core-security-sdk
   - Asset, Finding, Evidence, Event and AuthorizationScope schemas.
   - Validation, serialization, versioning and compatibility fixtures.
   - Evidence digest verification and audit-event helpers.
   - Initial Python SDK; add Go/Rust bindings only against stable contracts.
2. blue-logsentinel
   - JSON/structured log ingestion and normalization.
   - Deterministic, explainable detection rules.
   - Event correlation and evidence-backed findings.
   - Safe handling of malformed, oversized and sensitive log records.
3. red-webprobe
   - Explicit target registration and authorization scope.
   - Passive HTTP response, security header, cookie and TLS inspection.
   - Passive technology hints with confidence and provenance.
   - Safe request limits, redirect scope enforcement and reproducible reports.

## Phase 2 — Linux engineering and integration
- Distribution CI for Ubuntu LTS, Debian stable, Fedora and Arch Linux.
- Non-root tests and least-privilege checks.
- Shared Finding and Evidence contracts across the first tools.
- Cross-tool integration fixtures and deterministic end-to-end tests.
- Installation, upgrade, rollback and uninstall validation.

## Phase 3 — Expand core capabilities
- Network monitoring and scoped discovery.
- Vulnerability lifecycle and assessment reporting.
- Phishing analysis and threat intelligence triage.
- Asset registry, policy and audit services when justified by actual integration needs.

## Phase 4 — Advanced research and operations
- Incident workflow and SIEM capabilities.
- Malware static analysis and isolated research lab.
- Endpoint and cloud security tools.
- CyberRange, DetectionLab, AIThreatLab and SecurityBench.

## Phase 5 — Integrated platform
- Correlated assets, findings, evidence, incidents and remediation.
- RBAC, approval workflows, auditable decision history.
- Human-approved response actions.
- Plugin isolation and compatibility contracts.

## Definition of done
A tool is not complete until it has:
- Clear problem statement, specification and threat model.
- Functional implementation with no placeholder claims.
- Clean Linux installation and documented supported distributions.
- Unit, integration, security and adversarial-input tests.
- Least-privilege behavior and documented permissions.
- Dependency and secret scanning; SBOM for release artifacts.
- Reproducible examples and operator documentation.
- Independent review of security-sensitive behavior.
- No unresolved critical security issues.
- Versioned release notes and rollback guidance.

## Delivery rule
Maintain balance across Blue Team, Red Team and Research, but do not create empty repositories or dilute quality by starting every tool simultaneously. Complete and validate a small number of foundations and useful tools, then expand using their proven patterns.
