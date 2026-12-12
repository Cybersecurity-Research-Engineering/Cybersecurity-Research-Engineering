# Tool Catalogue

This is a roadmap, not a claim that every tool is implemented. Each tool receives an independent repository, specification, threat model, tests, Linux support matrix and release process.

## Blue Team

| Tool | Purpose | Initial language direction |
|---|---|---|
| ThreatWatch | Threat intelligence collection and triage | Python |
| LogSentinel | Structured log ingestion, detection and correlation | Rust / Python |
| NetGuardian | Network telemetry and monitoring | Go |
| FileIntegrity | File integrity monitoring | Rust |
| PhishDetect | Phishing message and URL analysis | Python |
| MalwareScope | Static malware triage and metadata extraction | Rust / Python |
| VulnTracker | Vulnerability lifecycle and remediation tracking | Python |
| AuthShield | Authentication and access anomaly monitoring | Go |
| IncidentFlow | Incident response workflow and evidence tracking | Python |
| SIEMLite | Event ingestion, search and correlation | Go / Python |
| CloudGuard | Cloud posture assessment | Go |
| EndpointGuard | Endpoint telemetry and detection | Rust / Go |
| **ExposureGraph** | Correlate assets, vulnerabilities, reachability, identity and controls into explainable exposure paths | Python / Go |
| **PatchVerify** | Independently verify vulnerability remediation and detect regressions | Python / Rust |

## Red Team — authorized assessment only

| Tool | Purpose | Initial language direction |
|---|---|---|
| ReconForge | Scoped asset discovery and inventory | Go |
| PortScope | Controlled port and service discovery | Rust |
| WebProbe | Passive web configuration and safe validation | Python |
| APIProbe | API security configuration and authorization assessment | Python |\n| APIContractAudit | Offline OpenAPI security-contract linting; no deployed endpoint testing | Python |
| VulnScan | Vulnerability identification with safe checks | Go |
| HeaderCheck | Offline HTTP security-header and cookie-attribute review from captured metadata | Python |
| TLSAnalyzer | TLS configuration assessment | Rust |
| PasswordAudit | Password policy and hash-strength auditing on authorized data | Rust |
| AccessTest | Authorization boundary testing in approved environments | Python |
| CloudAudit | Cloud security assessment | Go |
| ContainerAudit | Container image and runtime security assessment | Go |
| ReportForge | Reproducible assessment reports | Python |
| **SurfaceScout** | Authorized attack-surface inventory and change detection | Go |
| **VulnProof** | Non-destructive, evidence-backed validation of suspected vulnerabilities | Rust / Python |

Active testing requires explicit authorization, declared scope, exclusions, rate limits and audit logs. No stealth, persistence, credential theft or uncontrolled exploitation.

## Security Research
- CyberRange: isolated training and validation environments.
- AttackGraph: model relationships between assets, weaknesses and attack paths.
- ThreatIntel: research and normalize threat intelligence.
- AIThreatLab: evaluate AI/ML security and robustness.
- MalwareLab: isolated malware research workflows.
- DetectionLab: reproducible detection engineering experiments.
- SecurityBench: benchmarks for accuracy, performance and false-positive behavior.

## Shared infrastructure
core-security-sdk, core-evidence-engine, core-asset-registry, core-policy-engine, core-event-schema, core-audit-engine, and platform-integration-hub.

## Repository naming
Use lowercase kebab-case and prefixes: blue-, red-, research-, core-, and platform-. Do not create empty repositories in bulk. Create each repository when its specification, ownership and initial implementation are ready.
