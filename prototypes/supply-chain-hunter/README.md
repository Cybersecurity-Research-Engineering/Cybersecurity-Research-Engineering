# SupplyChainHunter

Offline-first software supply-chain and SBOM assessment prototype.

## Supported input
- CycloneDX JSON 1.4, 1.5 and 1.6
- SPDX JSON 2.3
- Optional local advisory JSON:
  `{"advisories":[{"id":"ADV-1","purl":"pkg:pypi/example@1.0","affected_versions":["1.0"],"severity":"high"}]}`

## Run
```bash
PYTHONPATH=../../core-security-sdk/python python supply_chain_hunter.py --sbom examples/cyclonedx.json
PYTHONPATH=../../core-security-sdk/python python supply_chain_hunter.py --sbom examples/spdx.json --advisories examples/advisories.json --out report.json
```

## Analysis
- Package identity and PURL completeness.
- Supported package artifact hashes and malformed digest detection.
- Declared license metadata completeness.
- Dependency-edge reference integrity.
- Optional exact-PURL/exact-version matching against a locally supplied advisory feed.
- Emits shared Asset, Finding and Evidence Metadata contract records.

## Safety and limitations
No network access, registry lookups, package installation, build-script execution, dynamic dependency resolution or remediation. Exact version matching is not semantic-version range matching and does not resolve distribution backports. It does not authenticate SBOM provenance, verify that a supplied hash matches a downloaded artifact, determine exploitability, or provide legal license advice. Treat results as review leads, not proof of compromise or compliance.
