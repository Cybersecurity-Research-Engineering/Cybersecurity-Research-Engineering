# Red SurfaceScout — Tool Specification

**Repository target:** red-surface-scout  
**Division:** Red Team  
**Initial implementation:** Go  
**Operating model:** CLI-first, Linux-native, explicitly authorized scope only

## Problem
Authorized assessments often begin with incomplete asset inventories. Unknown subdomains, exposed services, forgotten staging systems and configuration changes create blind spots. SurfaceScout builds a reproducible inventory of assets that are explicitly within an engagement's approved scope.

## MVP
- Accept a signed or locally approved scope file containing exact domains, IP/CIDR ranges, exclusions, time window, request limits and engagement metadata.
- Validate every resolved address and redirect against the allowlist before connecting.
- Perform conservative DNS resolution and passive certificate-transparency/provider-data imports where legally and operationally appropriate.
- Perform low-impact service identification only when the scope explicitly permits it.
- Track asset observations and changes between runs.
- Export versioned Asset and Finding records plus machine-readable JSON and human-readable reports.
- Record provenance, timestamps, resolver/source, tool version and evidence digests.

## Explicit non-goals
No stealth, evasion, persistence, credential attacks, exploitation, brute-force enumeration, unbounded crawling, third-party target expansion or automatic scanning of discovered assets outside the original allowlist. Discovery never expands authorization.

## Architecture
1. Scope parser and validator.
2. Source adapters (DNS, approved passive datasets, operator-supplied inventory).
3. Scope enforcement middleware.
4. Bounded resolver and optional low-impact probe engine.
5. Asset normalization and change detector.
6. Evidence writer and report exporter.

## Safety controls
- Fail closed for missing, expired, ambiguous or invalid scope.
- Exclusions take precedence over inclusions.
- Re-check every resolved IP, CNAME, redirect and connection destination.
- Conservative concurrency, rate, timeout and total-work budgets.
- No arbitrary user-supplied shell commands or external binaries.
- Dry-run plan before active probes; explicit confirmation for active mode.
- Redact secrets and avoid collecting response bodies unless necessary.

## Linux requirements
Support Ubuntu LTS, Debian stable, Fedora and Arch Linux after CI verification. Run as an unprivileged user by default; do not require raw sockets for MVP. Provide reproducible Go builds, checksums, shell completion and clean uninstall. No daemon required for CLI MVP.

## Tests
Unit tests for CIDR/domain normalization, IDNA, IPv4/IPv6, CNAME chains, exclusions, redirect boundaries, DNS rebinding, scope expiry and malformed scope files. Integration tests use local fixtures and controlled test networks only. Fuzz parsers and ensure no request can escape scope. Verify non-root operation and deterministic exports.

## Acceptance criteria
- Zero out-of-scope connections in adversarial scope tests.
- Repeated runs produce stable asset identities and explainable diffs.
- Every observation has source provenance.
- All network activity is bounded and auditable.
- Linux installation and test matrix passes before support claims.
