# Cybersecurity Research & Engineering

An open-source ecosystem for Blue Team, Red Team, and security research tools. Linux is a first-class supported platform.

## Mission
Build modular, independently installable, secure-by-default tools that produce reproducible, evidence-backed results.

## Divisions
- Blue Team: detection, monitoring, investigation, response and recovery.
- Red Team: explicitly authorized reconnaissance and security assessment.
- Security Research: controlled experiments, malware analysis in isolation, AI security and benchmarks.
- Shared Infrastructure: schemas, SDKs, evidence, assets, policy, events, identity and audit.
- Integrated Platform: correlate findings, evidence, assets, incidents and remediation across tools.

## Linux-first commitment
Initial distribution targets are Ubuntu LTS, Debian stable, Fedora and Arch Linux. Every tool must document tested distributions, dependencies, privilege requirements, installation, upgrade and uninstall paths. CI must test installation, non-root operation, permission boundaries and runtime behavior. No tool may silently require root.

## Initial implementation order
1. `core-security-sdk`: versioned contracts, validation, evidence references, authorization scope and audit events.
2. `blue-logsentinel`: structured log ingestion, normalization, deterministic detection and correlation.
3. `red-webprobe`: passive HTTP/TLS/security configuration assessment and safe scoped checks.
4. Cross-tool integration and Linux distribution CI.

## Safety
Active Red Team testing requires explicit authorization, target scope, exclusions, rate limits and auditability. No stealth, persistence, credential theft or uncontrolled malware execution. Malware analysis must be isolated.

## Status
This repository coordinates architecture, standards, governance and roadmap. The catalogue is a plan, not a claim that every listed tool is already implemented. Individual tools will have independent repositories and release gates.
