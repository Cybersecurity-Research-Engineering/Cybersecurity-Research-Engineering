# Cybersecurity Research & Engineering

A Linux-first open-source ecosystem for Blue Team, authorized Red Team and security research.

## Mission
Build modular, independently testable security tools that produce reproducible, evidence-backed results and share versioned contracts.

## Divisions
- Blue Team: detection, monitoring, investigation, response and recovery.
- Red Team: explicitly authorized reconnaissance and security assessment.
- Security Research: controlled experiments, isolated malware analysis, AI security and benchmarks.
- Shared Infrastructure: schemas, SDKs, evidence, assets, policy, events and audit.
- Integrated Platform: correlate findings, assets, evidence, incidents and remediation.

## Tools and prototypes
- **SurfaceScout** — explicit-scope hostname validation and DNS observations, with offline scope-validation mode.
- **VulnProof** — offline package/advisory exact-version matching.
- **ExposureGraph** — explainable exposure prioritization.
- **PatchVerify** — read-only Linux package inventory and expected-state verification.
- **HeaderCheck** — offline HTTP security-header and cookie-flag review.
- **APIContractAudit** — offline OpenAPI 3.x JSON security-contract linting.
- **SupplyChainHunter** — offline CycloneDX 1.4–1.6 and SPDX 2.3 JSON SBOM analysis, dependency-reference integrity, package identity and local advisory matching.
- **Core Security SDK** — Python reference implementation for shared contracts, evidence digests, scope policy and audit events.
- **Shared JSON Schemas** — Draft 2020-12 contracts for Asset, Finding, Evidence Metadata, Authorization Scope and Audit Event.

All tools remain prototypes. The SBOM and advisory checks are static signals, not proof of compromise, exploitability, package provenance or license compliance.

## Common contracts and compatibility
The schemas in `schemas/v1` are the language-neutral interchange definition. Python `jsonschema` and Node.js Ajv validate the same valid/invalid fixture corpus and generated reports in CI. The latest verified run checked 2,504 shared-contract records across nine reports in both runtimes. Tool adapters can emit shared Asset/Finding/Evidence records; SupplyChainHunter emits them by default, while existing prototypes expose them with `--contracts`.

See:
- [Schema governance](schemas/README.md)
- [Core Security SDK](core-security-sdk/README.md)
- [Tool catalogue](docs/tools/catalogue.md)
- [Architecture overview](docs/architecture/overview.md)
- [Repository separation and migration plan](docs/architecture/repository-migration-plan.md)
- [Vulnerability hunting prototypes](prototypes/vulnerability-hunting/README.md)
- [SupplyChainHunter](prototypes/supply-chain-hunter/README.md)

## Linux-first commitment
Initial distribution targets are Ubuntu LTS, Debian stable, Fedora and Arch Linux. Every tool must document tested distributions, dependencies, privilege requirements, installation, upgrade and uninstall paths. No tool may silently require root. CI exercises Python 3.11–3.13 on Ubuntu and non-root smoke tests on Debian stable, Fedora and Arch Linux. Full install/upgrade/uninstall and permission-boundary coverage remains pending.

## Security and release posture
Active Red Team testing requires explicit authorization, target scope, exclusions, rate limits, redirect/IP boundary enforcement and auditability. No stealth, persistence, credential theft or uncontrolled exploitation. Blue Team collection is read-only by default. Malware analysis must be isolated.

The [internal adversarial review](docs/security/internal-adversarial-review-2026-12-12.md) records remaining risks and release blockers. It is not an independent third-party security audit; [Issue #7](https://github.com/abeezfaulad/Cybersecurity-Research-Engineering/issues/7) tracks that required review. Do not treat any prototype as production-ready.

## Repository model

This repository is the public **ecosystem hub**: it owns the architecture, catalogue, roadmap, governance, cross-project integration guidance and migration record. Each tool and shared component is intended to have its own independently versioned public repository under [abeezfaulad](https://github.com/abeezfaulad).

The target repositories, dependency boundaries, extraction rules, security gates and phased migration sequence are documented in the [repository migration plan](docs/architecture/repository-migration-plan.md).

During migration, source remains here as the current reference implementation. No prototype source is considered moved until its independent repository has been created, its history/source parity verified, its own CI and security policy established, and the umbrella links updated. S.I.G.I.L and unrelated research projects remain outside this ecosystem.
