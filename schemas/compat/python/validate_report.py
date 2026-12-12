"""Validate common contract records embedded in tool-generated JSON reports."""
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from core_security_sdk import verify_evidence

ROOT = Path(__file__).resolve().parents[3]
SCHEMA_DIR = ROOT / "schemas" / "v1"
SCHEMAS = {
    "assets": json.loads((SCHEMA_DIR / "asset.schema.json").read_text(encoding="utf-8")),
    "findings": json.loads((SCHEMA_DIR / "finding.schema.json").read_text(encoding="utf-8")),
    "evidence": json.loads((SCHEMA_DIR / "evidence.schema.json").read_text(encoding="utf-8")),
}


def bundles(report):
    if not isinstance(report, dict):
        return
    if report.get("tool") == "SupplyChainHunter" and all(
        isinstance(report.get(key), list) for key in ("assets", "findings", "evidence")
    ):
        yield report
    contracts = report.get("contracts")
    if isinstance(contracts, dict):
        yield contracts


def main(paths):
    if not paths:
        raise SystemExit("usage: validate_report.py REPORT.json [REPORT.json ...]")
    checked = 0
    for path in paths:
        report = json.loads(Path(path).read_text(encoding="utf-8"))
        found = False
        for bundle in bundles(report):
            found = True
            payloads = {item["evidence_id"]: item["content"] for item in bundle.get("evidence_payloads", [])}
            for evidence in bundle["evidence"]:
                payload = payloads.get(evidence["evidence_id"])
                if payload is None or not verify_evidence(evidence, payload.encode("utf-8")):
                    raise ValueError(f"{path}: evidence payload digest verification failed for {evidence['evidence_id']}")
            for field, schema in SCHEMAS.items():
                validator = Draft202012Validator(schema, format_checker=FormatChecker())
                for index, record in enumerate(bundle[field]):
                    errors = list(validator.iter_errors(record))
                    if errors:
                        raise ValueError(f"{path}: {field}[{index}] violates schema: {errors[0].message}")
                    checked += 1
        if not found:
            raise ValueError(f"{path}: no shared contract bundle found")
    print(f"Python/jsonschema validated {checked} generated shared-contract records across {len(paths)} reports.")


if __name__ == "__main__":
    main(sys.argv[1:])
