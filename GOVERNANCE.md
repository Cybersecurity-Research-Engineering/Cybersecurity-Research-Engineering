# Governance

## Purpose

Cybersecurity Research & Engineering is an open-source ecosystem for Linux-first defensive security engineering, explicitly authorized security assessment, and reproducible security research.

The ecosystem is coordinated through this repository. Individual tools may become independent repositories when their engineering and security gates are met.

## Decision model

- Repository maintainers are responsible for reviewing and accepting changes.
- Technical decisions must be recorded in issues, pull requests, or architecture decision records when they affect shared contracts, security boundaries, compatibility, or repository ownership.
- Security-sensitive changes require a documented threat-model impact and tests for both expected and adversarial inputs.
- A passing CI run is necessary evidence, not a substitute for code review or security review.
- No contributor may represent an unmerged proposal as an accepted project decision.
- Releases require explicit maintainer approval and a review of the release evidence.

This document does not claim that a committee, security team, service-level agreement, or independent review board currently exists.

## Ecosystem boundaries

The ecosystem contains the following workstreams:

- **Red SurfaceScout** — authorized attack-surface inventory and bounded discovery.
- **Red VulnProof** — safe, non-destructive vulnerability verification.
- **Blue ExposureGraph** — explainable exposure and dependency correlation.
- **Blue PatchVerify** — read-only-by-default Linux remediation verification.
- **Shared foundations** — schemas, SDKs, evidence formats, policy and audit contracts.

These names describe planned product boundaries; a name does not imply production readiness or a completed independent repository.

Other projects and research ecosystems are outside this organisation's scope. They must not be imported, coupled, or represented as part of this ecosystem without a separately reviewed proposal and explicit approval.

## Security principles

- Red Team activity requires explicit authorization, a defined scope, exclusions, bounded rates and request budgets, safe stop conditions, and auditable evidence.
- No stealth, persistence, credential theft, uncontrolled exploitation, or out-of-scope scanning.
- Blue Team collection and verification are read-only by default.
- Evidence must be attributable, integrity-checkable, minimally collected, and redacted where appropriate.
- Malware analysis must use an isolated environment and must not execute samples on contributor workstations or production systems.

## Repository creation and extraction

A tool may move to an independent repository only after:

1. Its purpose, threat model, interfaces and ownership are documented.
2. Shared contracts and compatibility requirements are defined.
3. Tests and supported-platform evidence are established.
4. Security review findings are resolved or explicitly accepted by maintainers.
5. History-preserving extraction and source-parity checks are planned.
6. The destination repository has its own CI, security policy, contribution guidance and release controls.

Creating a repository or extracting history is a separate administrative action. A roadmap entry is not evidence that the repository exists.

## Changes to governance

Propose changes through a pull request explaining the rationale, affected projects, security implications and migration path.
