# Repository Separation & Migration Plan

**Status:** approved architecture; migration not yet executed  
**Owner:** `abeezfaulad` (personal GitHub account)  
**Visibility target:** public for all source repositories  
**Umbrella:** `Cybersecurity-Research-Engineering` remains public and becomes the ecosystem hub.

## 1. Target repository topology

All repositories live under `github.com/abeezfaulad`. Each project owns its source, tests, CI, documentation, release notes and versioning.

| Repository | Responsibility | Initial source of truth |
|---|---|---|
| [Cybersecurity-Research-Engineering](https://github.com/abeezfaulad/Cybersecurity-Research-Engineering) | Ecosystem landing page, architecture, catalogue, roadmap, cross-project governance and integration guidance | This repository |
| [Core-Security-SDK](https://github.com/abeezfaulad/Core-Security-SDK) | Shared Python SDK: common records, scope policy, evidence metadata/digests and audit-event helpers | `core-security-sdk/` |
| [Security-Schemas](https://github.com/abeezfaulad/Security-Schemas) | Language-neutral JSON Schema contracts, compatibility policy and shared fixtures | `schemas/` |
| [SurfaceScout](https://github.com/abeezfaulad/SurfaceScout) | Authorized attack-surface discovery and scope-bounded DNS observations | `prototypes/vulnerability-hunting/surface_scout.py` plus its owned tests/docs |
| [VulnProof](https://github.com/abeezfaulad/VulnProof) | Offline, safe vulnerability/advisory verification | `prototypes/vulnerability-hunting/vuln_proof.py` plus its owned tests/docs |
| [ExposureGraph](https://github.com/abeezfaulad/ExposureGraph) | Blue Team exposure correlation and explainable prioritization | `prototypes/vulnerability-hunting/exposure_graph.py` plus its owned tests/docs |
| [PatchVerify](https://github.com/abeezfaulad/PatchVerify) | Read-only asset/package state and remediation verification | `prototypes/vulnerability-hunting/patch_verify.py` plus its owned tests/docs |
| [HeaderCheck](https://github.com/abeezfaulad/HeaderCheck) | HTTP response security-header and cookie-flag auditing | `prototypes/vulnerability-hunting/header_audit.py` plus its owned tests/docs |
| [APIContractAudit](https://github.com/abeezfaulad/APIContractAudit) | Offline OpenAPI contract security linting | `prototypes/vulnerability-hunting/api_contract_audit.py` plus its owned tests/docs |
| [SupplyChainHunter](https://github.com/abeezfaulad/SupplyChainHunter) | Offline SBOM structure, dependency identity/integrity and local advisory analysis | `prototypes/supply-chain-hunter/` |

S.I.G.I.L is a separate project and is not part of this ecosystem.

## 2. Dependency direction

Use one-way dependencies only:

```text
SurfaceScout ─────┐
VulnProof ────────┤
ExposureGraph ────┤
PatchVerify ──────┤──> Core-Security-SDK ───> Security-Schemas
HeaderCheck ──────┤
APIContractAudit ─┤
SupplyChainHunter ┘

Cybersecurity-Research-Engineering
  ├── documents and links every repository
  ├── records compatibility and release status
  └── hosts cross-project integration examples (not duplicated implementations)
```

- Schemas are the language-neutral contract authority.
- The SDK implements convenient reference helpers; it must not redefine schema semantics.
- Tools may depend on pinned, released SDK/schema versions, not on another tool's private internals.
- Avoid circular dependencies and avoid copying shared code into each tool.
- Keep integration adapters thin and optional.

## 3. Repository boundaries and required baseline

Every source repository should have:
- `README.md` with purpose, supported use, non-goals, install/use examples and explicit maturity label.
- `LICENSE` (use one ecosystem-wide license only after confirming the intended license; do not invent it).
- `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md` and version metadata.
- Independent tests and CI, supported Python/runtime matrix, dependency audit and reproducible build/package checks where applicable.
- Threat model and safe-use/authorization boundaries for security-sensitive tools.
- No secrets, real target data, credentials, private vulnerability reports or unredacted evidence in public history.
- Release tags and compatibility statements; no implied production-readiness from CI passing.

The umbrella repository retains the ecosystem README, catalogue, architecture, roadmap, governance, cross-project CI coordination and links. It should not remain the canonical home for tool implementations after migration is complete.

## 4. Migration inventory and extraction rules

Current source layout is not yet a clean one-tool-per-directory layout:
- Five tool implementations and a shared tests directory currently coexist under `prototypes/vulnerability-hunting/`.
- SupplyChainHunter has its own prototype directory.
- The SDK and schemas already have separate top-level directories.
- Tool design documents are under `docs/tools/`.

Therefore do not mechanically copy the entire vulnerability-hunting directory into every new repository. First map every test, fixture, example, workflow and dependency to exactly one owner. Move genuinely shared fixtures/contracts into Security-Schemas; keep tool-specific tests with the owning tool. If a test validates cross-tool behavior, retain a small integration test in the umbrella hub.

### History-preserving extraction

For each repository:
1. Freeze a migration source commit and record its SHA in the umbrella migration log.
2. Use a clean clone and a path-filtering history extraction (for example, `git filter-repo`) to preserve relevant commit history. Apply explicit path renames so each new repository has a conventional root layout.
3. Review the resulting tree, history, licenses, authorship and references before pushing.
4. Compare extracted files against the source commit using hashes; record intentional changes separately.
5. Add repository-specific metadata, CI and security documentation only after source parity is confirmed.
6. Keep the monorepo copies intact during the transition. Do not delete or archive source paths until the extracted repositories are verified and links have been updated.

## 5. Migration sequence

| Phase | Work | Exit criteria |
|---|---|---|
| 0 — Governance | Confirm license, security contact/reporting path, public-history secret scan, naming and baseline templates | No unresolved policy or secret-exposure blocker |
| 1 — Shared contracts | Extract Security-Schemas | Schema corpus and compatibility tests pass unchanged |
| 2 — Shared implementation | Extract Core-Security-SDK | SDK tests pass; dependency direction points to released schemas |
| 3 — Low-coupling tools | Extract HeaderCheck, APIContractAudit, PatchVerify | Each has isolated tests, CI, docs and threat-model review |
| 4 — Remaining tools | Extract ExposureGraph, VulnProof, SurfaceScout, SupplyChainHunter | Source parity, test ownership and security boundaries verified |
| 5 — Hub conversion | Replace implementation ownership with catalogue, links, architecture, integration examples and roadmap | Every moved tool links to its independent repository; no broken references |
| 6 — Release readiness | Independent reviews, package/install tests, compatibility matrix and first stable release decisions | Explicit sign-off per repository; no umbrella-wide blanket release |

The sequence is dependency-aware, not a claim that any project is currently release-ready. SurfaceScout and VulnProof require particularly careful authorization/scope and safe-verification reviews. SupplyChainHunter's output must remain advisory evidence, not a claim of compromise or exploitability.

## 6. Compatibility and release policy

- Each repository versions independently using semantic versioning once its public API is stable.
- The SDK publishes its own compatibility policy and deprecation window.
- Schema changes are classified as backward-compatible, additive, or breaking; breaking changes require a new schema major version.
- Tool releases pin supported SDK/schema ranges and test the declared matrix.
- The umbrella catalogue records each project's current version, maturity, supported platforms, latest release and known limitations.
- Cross-repository changes use linked issues/PRs and a compatibility checklist. Never imply that a merged documentation PR means a tool has passed security review.

## 7. Public repository security controls

Before source is moved or made newly visible:
- Scan the complete Git history for secrets and sensitive data; rotate/revoke any exposed credential rather than merely deleting the latest copy.
- Enable secret scanning/push protection and Dependabot where available; run code scanning appropriate to each language.
- Use least-privilege CI permissions, pinned third-party actions and protected release workflows.
- Publish a clear vulnerability-reporting path. Keep exploit details and private reports out of public issues.
- Require explicit authorization, scope allowlists, exclusions, safe rate limits and redirect/IP boundary checks for any active network behavior.
- Keep Blue Team collection read-only by default; isolate malware-analysis workflows.

## 8. Current execution status

- [x] Ownership, umbrella role and public visibility decisions recorded.
- [x] Existing umbrella repository inspected; it is already public, on `main`, and has open draft PRs #8 and #9.
- [x] Target repository map and migration sequence defined.
- [ ] Create the nine independent repositories.
- [ ] Extract source and history; no source has been moved or deleted.
- [ ] Add per-repository CI/security baselines and verify source parity.
- [ ] Convert umbrella implementation paths to historical/archive references after successful migration.

The connected GitHub integration used for this planning change does not expose a repository-creation operation. Repository creation and the actual history-preserving pushes must be performed with GitHub's repository-creation UI/API or an authorized Git client. This limitation does not change the approved target architecture.

## 9. Source references

- [Umbrella repository](https://github.com/abeezfaulad/Cybersecurity-Research-Engineering)
- [Tool catalogue](../tools/catalogue.md)
- [Architecture overview](overview.md)
- [Security governance](../governance/security-policy.md)
- [GitHub: repository visibility and security](https://docs.github.com/en/repositories/creating-and-managing-repositories/about-repositories)
