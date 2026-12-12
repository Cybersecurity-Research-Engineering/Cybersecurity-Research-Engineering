# Ecosystem Architecture

## Goals
The ecosystem is polyglot and contract-first. Each tool is independently installable and operable while sharing data formats, evidence conventions, authorization semantics, and integration interfaces. This repository coordinates architecture and standards; executable tools live in separate repositories.

## Divisions
- Blue Team: telemetry collection, detection, investigation, response and recovery.
- Red Team: authorized discovery and controlled security assessment.
- Research: reproducible experiments, isolated malware analysis, detection evaluation and AI security.
- Shared infrastructure: schemas, SDKs, evidence, asset identity, policy, event transport, plugins, identity and audit.
- Integrated platform: search, correlation, case management, reporting and workflow across tools.

## Shared data contracts
Use versioned, language-neutral JSON Schema initially.

- **Asset:** stable ID, type, canonical locator, environment, labels, timestamps and provenance.
- **Finding:** ID, source tool/version, asset, observation time, title, description, category, severity, confidence, evidence references, reproduction/verification method, remediation, status and history.
- **Evidence:** ID, media type, content digest, storage reference, collection time, collector/version, source asset, acquisition method and redaction state.
- **Event:** ID, event and ingestion times, source, schema version, asset references, event type, normalized attributes and raw-evidence reference.
- **AuthorizationScope:** engagement ID, authorized owner/contact, allowed and excluded targets, permitted test classes, time window, rate/resource limits, approval reference and revocation state.
- **Assessment, Incident, Indicator, Remediation:** versioned objects linking tools, assets, findings, evidence, operators, decisions and outcomes.

Severity and confidence are distinct. A high-severity hypothesis with weak evidence must not be represented as a confirmed critical issue.

## Integration flow
1. A tool emits a versioned event or finding.
2. Producer and consumer validate the contract.
3. Evidence is stored with integrity metadata and access controls.
4. Asset identity is resolved and related records are linked.
5. Policy controls who may view, modify, approve or execute actions.
6. Audit records preserve consequential access and decisions.
7. Humans approve consequential response or testing actions.

A finding from one tool never grants another tool permission to act.

## Language selection
- Python: analysis, detection, automation, ML and reporting.
- Rust: parsers, integrity-sensitive components and high-performance agents.
- Go: network services, collectors and concurrency-heavy/cloud tools.
- TypeScript: dashboards, APIs and developer tooling.
- C: carefully scoped low-level systems and protocol research.

Choose languages per workload; do not force every language into every tool.

## Shared service boundaries
Security SDK; Evidence Engine; Asset Registry; Policy Engine; Event Bus; Plugin Framework; Identity Service; Audit Engine. Avoid distributed services until there is a demonstrated need. Initial tools may use local libraries and files with migration paths.

## Security requirements
Threat-model each component; validate untrusted input; use least privilege; protect secrets; bound resource use; make active operations opt-in and auditable; pin/constrain dependencies; generate SBOMs for releases; test unit, integration, security and compatibility behavior; document residual risks.
