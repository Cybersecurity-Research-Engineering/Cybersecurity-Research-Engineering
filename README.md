# Cybersecurity Research & Engineering

An open-source ecosystem for Blue Team, Red Team, and security research tools. Linux is a first-class supported platform.

## Mission
Build modular, independently installable, secure-by-default tools that produce reproducible, evidence-backed results.

## Divisions
- Blue Team: detection, monitoring, investigation, response and recovery.
- Red Team: explicitly authorized reconnaissance and security assessment.
- Security Research: controlled experiments, malware analysis in isolation, AI security and benchmarks.
- Shared Infrastructure: schemas, SDKs, evidence, assets, policy, events, identity and audit.
- Integrated Platform: correlate findings, evidence, assets, incidents and remediation.

## Current implementation
The central repository currently contains:
- **Core Security SDK prototype** (core-security-sdk/python): bounded strict JSON parsing, Asset/Finding validation, evidence SHA-256 integrity metadata, explicit authorization-scope validation, exact-match target/test policy checks, and hash-linked audit events.
- **Red SurfaceScout**: explicit-scope hostname handling.
- **Red VulnProof**: offline package/advisory matching.
- **Blue ExposureGraph**: explainable exposure prioritization.
- **Blue PatchVerify**: read-only Linux package inventory and expected-state checks.
- **Red HeaderCheck**: offline HTTP security-header and cookie-flag review.
- **Red APIContractAudit**: offline OpenAPI JSON security-contract review.

These are prototypes, not stable releases. Static findings are not proof of runtime exploitability. The SDK's authorization checks do not establish the authority of an approver or replace runtime policy enforcement. See each tool's documentation for limitations.

## Linux-first commitment
Initial distribution targets are Ubuntu LTS, Debian stable, Fedora and Arch Linux. Every tool must document tested distributions, dependencies, privilege requirements, installation, upgrade and uninstall paths. CI must test installation, non-root operation, permission boundaries and runtime behavior. No tool may silently require root.

## Engineering priorities
1. Evolve shared contracts into versioned, language-neutral schemas and compatibility tests.
2. Integrate the existing prototypes with common findings, evidence and audit interfaces.
3. Add SBOM and software-supply-chain assessment, identity exposure analysis, attack-path correlation, and AI application security research as independently tested workstreams.
4. Expand Linux distribution coverage, security testing, packaging and independent review before claiming production readiness.

## Safety
Active Red Team testing requires explicit authorization, target scope, exclusions, rate limits and auditability. No stealth, persistence, credential theft or uncontrolled malware execution. Malware analysis must be isolated.

## Repository model
This repository coordinates architecture, shared foundations, prototypes, standards, governance and roadmap. Individual mature tools may move to independent repositories with separate release gates; no listed prototype is implied to be production-ready.
