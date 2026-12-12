# Blue PatchVerify — Tool Specification

**Repository target:** blue-patchverify  
**Division:** Blue Team  
**Initial implementation:** Python  
**Operating model:** Linux-native, read-only verification first

## Problem
A ticket marked “patched” is not proof that the vulnerability is fixed. Updates may fail, services may still load vulnerable binaries, containers may retain old layers, configuration may drift back, or a patch may introduce regressions. PatchVerify independently checks the actual post-remediation state.

## MVP
- Import a remediation plan containing finding IDs, affected assets, expected fixed versions/configuration and verification criteria.
- Collect state from trusted package-manager outputs, SBOMs, container/image metadata and operator-provided evidence.
- Verify package version and vendor backport semantics rather than relying on naive string comparison.
- Verify relevant service/process version where supported and permissioned.
- Compare configuration against the intended secure baseline.
- Re-check the original detection condition with safe, non-destructive checks.
- Produce fixed, partially fixed, not fixed, regressed or inconclusive results with evidence.
- Link verification results to original findings and audit history.

## Non-goals
No automatic patch installation, service restart, configuration mutation or destructive regression testing in MVP. No assumption that a version number alone proves remediation when vendor backports or runtime-loaded components matter.

## Architecture
Plan importer → asset identity resolver → read-only collectors → vendor/package-aware version evaluator → configuration verifier → safe re-check rules → evidence/report exporter.

## Linux requirements
Ubuntu LTS, Debian stable, Fedora and Arch Linux targets. Use package-manager adapters for dpkg/apt metadata, RPM/DNF metadata and pacman. Do not require root for imported evidence. If live system queries require elevated access, isolate that operation and document exact permissions; never run the whole tool as root by default.

## Tests
Vendor backport cases, epoch/version ordering, distro package revisions, held packages, kernel running-vs-installed version, container stale layers, service still running old binary, configuration drift, partial rollout, inaccessible hosts and stale evidence. Use disposable VM/container fixtures; never mutate the host during tests.

## Acceptance criteria
- Verification distinguishes package-installed state from running-process state where applicable.
- Vendor backports are handled using distro advisories or explicit trusted metadata.
- Inconclusive is supported when evidence is insufficient.
- All checks are read-only in MVP.
- Every result includes evidence, source timestamps and verifier version.
