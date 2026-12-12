# Red VulnProof — Tool Specification

**Repository target:** red-vulnproof  
**Division:** Red Team  
**Initial implementation:** Rust core with Python rule authoring/reporting  
**Operating model:** CLI-first, Linux-native, authorized validation only

## Problem
Scanner output frequently contains false positives, stale version matches or findings without evidence. VulnProof validates a suspected issue using the least intrusive available check and records why the result is confirmed, rejected or inconclusive.

## MVP
- Ingest candidate findings from SARIF, CycloneDX, SPDX, JSON and the ecosystem Finding contract.
- Validate asset identity and authorization scope before any network interaction.
- Use deterministic, non-destructive checks: version/configuration inspection, safe HTTP metadata checks, TLS configuration checks and package/advisory matching.
- Distinguish confirmed, likely, not-reproducible and inconclusive outcomes.
- Keep severity, confidence, exploitability and evidence quality separate.
- Generate a verification record with exact check, inputs, timestamps, tool/rule version, evidence references and limitations.
- Export SARIF and ecosystem Finding records.

## Safety boundaries
No exploit payloads, shell execution, code execution, file writes, credential harvesting, persistence, stealth or destructive tests. No automatic fallback from a safe check to exploitation. Active network validation requires an explicit allowlist, permitted check class, rate budget and operator confirmation. Unknown scope means no network activity.

## Rule model
Each rule declares:
- Stable rule ID and version.
- Affected product/configuration and supported evidence.
- Preconditions and required authorization class.
- Non-destructive validation procedure.
- Expected observations for true/false/inconclusive outcomes.
- Severity mapping rationale and confidence limits.
- False-positive considerations and remediation guidance.

Rules must be reviewed and fixture-tested. Do not infer vulnerability solely from a banner when stronger evidence is unavailable; label such results as suspected.

## Architecture
Parser/adapters → scope gate → rule registry → bounded check executor → evidence capture/redaction → result classifier → SARIF/Finding exporters.

## Linux requirements
Ubuntu LTS, Debian stable, Fedora and Arch Linux targets. No root for ordinary checks. Use system TLS and CA configuration safely. Reproducible Rust builds, pinned Python dependencies, offline rule-bundle verification and checksums.

## Tests
Fixture-based true/false/inconclusive cases; malformed and oversized inputs; redirect and DNS boundary tests; timeouts; rate limiting; TLS certificate edge cases; parser fuzzing; dependency/advisory matching; evidence redaction; scope bypass tests. All network tests run against localhost fixtures or explicitly controlled labs.

## Acceptance criteria
- Every conclusion links to reproducible evidence and a versioned rule.
- Inconclusive is a valid outcome; the tool must not force a binary verdict.
- No out-of-scope network requests.
- No exploit execution or destructive behavior in the MVP.
- Independent review of rule semantics before stable release.
