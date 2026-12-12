# Blue ExposureGraph — Tool Specification

**Repository target:** blue-exposuregraph  
**Division:** Blue Team  
**Initial implementation:** Python analytics engine; Go collectors/adapters only where justified  
**Operating model:** Linux-native, local-first, API/CLI capable

## Problem
A CVE list alone does not tell defenders what is truly urgent. Teams need to correlate vulnerable software with asset importance, network reachability, identity exposure, compensating controls, exploit intelligence and patch state without treating a theoretical match as a confirmed breach.

## MVP
- Import assets and software inventory from operator exports, SBOMs (CycloneDX/SPDX), package inventories and approved cloud/container inventory sources.
- Ingest vulnerability/advisory feeds with source timestamps and provenance.
- Match affected package/product versions with explicit ecosystem and version-range semantics.
- Correlate exposure context: internet reachability, service role, environment criticality, identity privilege, known exploitation status and compensating controls when data is available.
- Build explainable asset → component → vulnerability → exposure-path relationships.
- Rank remediation candidates using transparent factors and configurable weights; never present a proprietary score as objective truth.
- Track stale, missing and conflicting source data.
- Export evidence-backed Findings and remediation queues.

## Prioritization model
Keep separate fields for technical severity, confidence in asset match, exploit intelligence, reachability, business criticality, and remediation status. Show the contributing factors and missing data. CVSS/EPSS/KEV or vendor advisories are inputs, not substitutes for local context. Never claim an asset is exploitable solely because a package version matches.

## Architecture
Ingestion adapters → normalization and provenance → asset/software identity resolution → advisory matcher → exposure graph → explainable prioritizer → finding/evidence export and API.

## Safety and privacy
Read-only collection by default. No exploitation, intrusive probing or automatic remediation. Protect inventory and topology as sensitive data. Apply least privilege, encryption at rest where configured, access control, audit and configurable retention. Avoid collecting credentials or unnecessary personal data.

## Linux requirements
Ubuntu LTS, Debian stable, Fedora and Arch Linux targets. Run unprivileged for imported data. Any live collectors must document precise permissions and remain optional. Support offline ingestion and reproducible Python environments.

## Tests
Version-range edge cases, distro backports, epoch/release semantics, renamed packages, containers, duplicate assets, stale feeds, CVE aliases, conflicting advisories, missing telemetry, graph cycles and deterministic ranking. Include fixture datasets with expected explanations. Test that missing evidence lowers confidence rather than silently increasing risk certainty.

## Acceptance criteria
- Every prioritization has a human-readable explanation.
- Asset matching confidence is distinct from vulnerability severity.
- Stale and conflicting intelligence is visible.
- No unsupported exploitability claims.
- Defenders can export and reproduce each decision.
