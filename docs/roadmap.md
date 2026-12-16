# Development Roadmap

This roadmap sequences implementation; dates are planning estimates, not release promises. Work is accepted only when implementation and evidence satisfy the relevant quality gates.

## Current delivery snapshot — 2026-12-16

The ecosystem has moved beyond the original foundation-only plan, but remains a prototype research ecosystem and is **not production-ready**.

- Shared Draft 2020-12 schemas exist for Asset, Finding, Evidence Metadata, Authorization Scope and Audit Event.
- The Python Core Security SDK provides bounded strict JSON parsing, runtime validators, evidence digests, scope-structure checks, audit events and observation adapters.
- Python and Node.js CI validate the shared schema fixtures and generated tool reports. The latest recorded main-branch push run (commit `5243261`) completed successfully; its documentation describes 2,502 generated contract records across nine reports.
- CI includes Python 3.11–3.13 and non-root smoke coverage on Debian stable, Fedora and Arch Linux. This is not equivalent to full installation/upgrade/uninstall validation on every supported distribution.
- Prototype implementations exist for SurfaceScout, VulnProof, ExposureGraph, PatchVerify, HeaderCheck, APIContractAudit and SupplyChainHunter. Their documented limitations remain in force; a prototype or a passing test suite is not a production-readiness claim.
- Cross-tool native-report adapters and conformance tests are under review in open draft PRs. They must not be treated as merged functionality.
- The independent third-party security review remains an explicit release blocker (Issue #7). The internal adversarial review is not independent.

## Phase 0 — Ecosystem foundation

- [x] Establish central repository and mission README.
- [x] Define architecture and shared contract concepts.
- [x] Define Linux-first support policy.
- [x] Catalogue planned tools and divisions.
- [x] Establish security/authorization and contribution policies.
- [x] Add versioned JSON Schemas and cross-runtime contract compatibility tests.
- [x] Establish CI baselines for Python, schema fixtures and non-root Debian/Fedora/Arch smoke tests.
- [ ] Complete dependency, secret and artifact supply-chain scanning with reviewed policy and actionable CI gates.
- [ ] Complete independent third-party security review and disposition findings.

## Phase 1 — Shared contracts and first operational tools

The following foundations and prototypes now exist; remaining work is hardening, integration and independent validation rather than treating these as unstarted projects.

1. **Core Security SDK and schemas:** strengthen evidence provenance/redaction, stable asset identity, authorization governance, audit checkpoint semantics and cross-language conformance. Keep report-local hashes distinct from authenticity claims.
2. **Red SurfaceScout:** complete fail-closed authorization enforcement before every network operation, including DNS/IP resolution, redirect and exclusion boundaries, request budgets and audit records. Keep active operations disabled unless these controls are independently reviewed.
3. **Red VulnProof:** expand deterministic offline verification and preserve confirmed/rejected/inconclusive distinctions. Do not introduce exploit execution, credential collection or destructive checks.
4. **Blue ExposureGraph:** improve asset/advisory identity matching, stale/conflicting-source handling and explainable prioritization. Keep severity, match confidence, reachability and business criticality as separate dimensions.
5. **Blue PatchVerify:** improve dpkg/rpm/pacman inventory coverage and vendor-backport-aware verification. Remain read-only and distinguish fixed, partially fixed, not fixed, regressed and inconclusive.
6. **Supporting offline tools:** continue HeaderCheck, APIContractAudit and SupplyChainHunter only with bounded parsers, explicit format support, evidence-backed outputs and adversarial tests.

## Phase 2 — Linux engineering and integration

- Expand distribution validation beyond smoke tests to installation, upgrade, rollback, permissions and uninstall behavior.
- Test supported tools as non-root by default; document narrowly scoped exceptions where unavoidable.
- Complete native-output adapter coverage and end-to-end CLI fixture tests for each integrated tool.
- Add cross-tool identity/correlation fixtures, deterministic replay and compatibility/version negotiation.
- Add property-based and fuzz testing for strict parsers, schema boundaries, package/version comparators and report adapters.
- Verify dependency provenance, lockfile integrity, SBOM generation and artifact attestations.

## Phase 3 — Expand core capabilities

- Add OSV-compatible affected ranges and ecosystem-specific version evaluators, including distro epochs and vendor backports.
- Improve SBOM conformance using official CycloneDX/SPDX fixtures and a standards-compliant Package URL implementation.
- Add Rust and/or Go conformance harnesses only when a real consumer requires them and the shared vectors can be maintained.
- Add asset-type-specific canonicalization rules with collision and cross-tool identity tests.
- Keep static signals distinct from verified runtime observations.

## Phase 4 — Advanced research and operations

- Incident workflow and SIEM capabilities.
- Malware static analysis and isolated research lab.
- Endpoint and cloud security tools.
- CyberRange, DetectionLab, AIThreatLab and SecurityBench.

## Phase 5 — Integrated platform

- Correlated assets, findings, evidence, incidents and remediation.
- RBAC, approval workflows, auditable decision history and externally anchored audit checkpoints.
- Human-approved response actions only.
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

Maintain balance across Blue Team, Red Team and Research, but do not create empty repositories or dilute quality by starting every tool simultaneously. Complete and validate a small number of foundations and useful tools, then expand using their proven patterns. Do not merge or release a prototype solely because CI is green; independent review and the relevant security gates remain mandatory.
