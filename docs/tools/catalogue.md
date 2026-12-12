# Tool Catalogue

This catalogue distinguishes implemented prototypes from planned tools. A listing is not a claim of release readiness.

## Blue Team

| Tool | Purpose | Direction |
|---|---|---|
| ExposureGraph | Explainable exposure prioritization and correlation | Python |
| PatchVerify | Read-only Linux package inventory and remediation verification | Python |
| ThreatWatch | Threat intelligence collection and triage | Python |
| LogSentinel | Structured log ingestion and detection | Rust / Python |
| NetGuardian | Network telemetry and monitoring | Go |
| FileIntegrity | File integrity monitoring | Rust |
| PhishDetect | Phishing message and URL analysis | Python |
| MalwareScope | Static malware triage and metadata extraction | Rust / Python |
| IncidentFlow | Incident response workflow and evidence tracking | Python |
| AuthShield | Authentication and access anomaly monitoring | Go |
| CloudGuard | Cloud posture assessment | Go |
| EndpointGuard | Endpoint telemetry and detection | Rust / Go |

## Red Team — authorized assessment only

| Tool | Purpose | Direction |
|---|---|---|
| SurfaceScout | Explicit-scope attack-surface inventory and DNS observations | Python prototype; Go direction |
| VulnProof | Offline package/advisory matching with explicit limitations | Python prototype; Rust direction |
| HeaderCheck | Offline HTTP security-header and cookie-attribute review | Python |
| APIContractAudit | Offline OpenAPI JSON security-contract linting | Python |
| ReconForge | Scoped asset discovery and inventory | Go |
| PortScope | Controlled port and service discovery | Rust |
| WebProbe | Passive web configuration and safe validation | Python |
| APIProbe | Authorized API security and authorization assessment | Python |
| TLSAnalyzer | TLS configuration assessment | Rust |
| AccessTest | Authorization boundary testing in approved environments | Python |
| CloudAudit | Cloud security assessment | Go |
| ContainerAudit | Container image and runtime security assessment | Go |
| ReportForge | Reproducible assessment reports | Python |

## Supply-chain security and research

| Tool | Purpose | Status |
|---|---|---|
| SupplyChainHunter | Offline CycloneDX/SPDX SBOM analysis, package identity, metadata and local advisory review | Implemented prototype |
| IdentityAttackGraph | Identity, service-account and privilege-path analysis | Planned |
| AttackPathEngine | Correlate assets, identities, vulnerabilities and exposure paths | Planned |
| AI Security Lab | Evaluate AI applications, agent permissions and data exposure | Planned |
| CyberRange | Isolated training and validation environments | Planned |
| ThreatIntelFusion | Normalize and correlate threat intelligence | Planned |

## Shared infrastructure

- `schemas/v1`: language-neutral JSON Schema Draft 2020-12 contracts.
- `core-security-sdk`: Python reference implementation and tool adapters.
- Future: signed evidence store, asset registry, policy engine, event transport and audit checkpoint service.

## Safety and release gates

Active Red Team testing requires explicit authorization, target scope, exclusions, rate limits, redirect/IP boundary enforcement and audit logs. No stealth, persistence, credential theft or uncontrolled exploitation.

The current prototypes are not production releases. Independent third-party security review, broader language/distribution coverage, packaging and formal evidence retention remain release gates.

## Repository naming

Use lowercase kebab-case and prefixes: `blue-`, `red-`, `research-`, `core-`, and `platform-`. Do not create empty repositories in bulk. Create each independent repository only when its specification, ownership and initial implementation are ready.
