# Consolidated Cybersecurity Product Portfolio

**Status:** Approved planning architecture. This is a product-boundary decision, not a claim that every product is implemented.

## Flagship products — build first
1. **Evidence & Assurance Platform** (core: EvidenceLedger): EvidenceLedger, RemediationReplay, ConfigDriftProof, SecurityAssuranceLab and PatchVerify.
2. **Workflow Authorization Engine** (core: AuthPath): AuthPath, WebLogicProbe, AgentBoundary and AccessTest.

## Consolidated products
3. **Attack Path Engine:** ExposureGraph, AttackPathLab, AttackPathEngine, IdentityAttackGraph and IdentityAttackSim. GhostPath is the current attack-path implementation/repository and should be reconciled here rather than duplicated.
4. **Vulnerability Validation:** VulnProof, ExploitabilityLab, VulnResearch and VulnTracker.
5. **Cloud Security:** CloudAudit, CloudGuard, CloudAttackSurface and CloudAttackSim; simulation is a mode.
6. **Threat Intelligence:** ThreatIntel, ThreatIntelFusion and ThreatWatch.
7. **Detection Core:** LogSentinel and SIEMLite. NetGuardian, AuthShield and EndpointGuard are collectors/adapters.
8. **Fuzzing:** ProtocolFuzzLab and PayloadSafetyLab.
9. **Incident Response:** IncidentLab and IncidentFlow.
10. **Discovery:** SurfaceScout, ReconForge, PortScope and NetworkProbe. Results feed the shared Asset Registry.
11. **Malware Analysis:** MalwareLab and MalwareScope.
12. **AI Security:** AI Security Lab and AIThreatLab. AgentBoundary belongs to Workflow Authorization Engine.

## Specialist products kept separate
- SupplyChainHunter
- SecretExposureAudit
- APIContractAudit
- ContainerAudit
- WirelessAuditLab
- PhishDetect (defensive detection)
- PhishResilienceLab (authorized simulation)

HeaderCheck, TLSAnalyzer and WebProbe are candidates for modules in a future Web Assessment product. Do not create separate low-value products without evidence of distinct demand.

## Shared infrastructure — capabilities, not separate product teams
- Core-Security-SDK
- Security-Schemas
- Evidence Engine
- Asset Registry
- Policy Engine
- Event Bus
- Plugin Framework
- Identity Service
- Audit Engine
- ReportForge capabilities

## Cross-product contracts
All products share versioned asset, finding, evidence, event and authorization-scope contracts. Do not introduce distributed-service dependencies prematurely; local libraries and file-backed stores are acceptable until operational needs justify services.

A finding from one product never grants another product permission to act. Active testing remains explicitly authorized, scoped, bounded, auditable and human-approved.

## Development sequence
- Phase 1: specify and prototype Evidence & Assurance Platform and Workflow Authorization Engine with threat models, schemas and deterministic offline MVPs.
- Phase 2: reconcile GhostPath into Attack Path Engine; integrate existing VulnProof, PatchVerify, ExposureGraph and SurfaceScout outputs.
- Phase 3: build remaining consolidated products based on demonstrated user need and reusable interfaces.
- Phase 4: mature packaging, independent security review, cross-platform adapters and release operations.

## Product maturity labels
Use proposed, specified, prototype, validated, independently-reviewed and released. Never call a product production-ready based only on passing unit tests.
