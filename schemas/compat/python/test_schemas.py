"""Validate the shared JSON Schema corpus and fixture compatibility."""
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[3]
SCHEMAS = ROOT / "schemas" / "v1"
VALID = ROOT / "schemas" / "fixtures" / "valid"
INVALID = ROOT / "schemas" / "fixtures" / "invalid"


class SharedSchemaCompatibilityTests(unittest.TestCase):
    def test_all_schemas_are_draft_2020_12(self):
        for schema_path in sorted(SCHEMAS.glob("*.schema.json")):
            with self.subTest(schema=schema_path.name):
                schema = json.loads(schema_path.read_text(encoding="utf-8"))
                Draft202012Validator.check_schema(schema)

    def test_valid_fixtures(self):
        for schema_path in sorted(SCHEMAS.glob("*.schema.json")):
            name = schema_path.name.replace(".schema.json", ".json")
            schema = json.loads(schema_path.read_text(encoding="utf-8"))
            instance = json.loads((VALID / name).read_text(encoding="utf-8"))
            validator = Draft202012Validator(schema, format_checker=FormatChecker())
            with self.subTest(fixture=name):
                self.assertEqual(list(validator.iter_errors(instance)), [])

    def test_invalid_fixtures_are_rejected(self):
        for schema_path in sorted(SCHEMAS.glob("*.schema.json")):
            name = schema_path.name.replace(".schema.json", ".json")
            schema = json.loads(schema_path.read_text(encoding="utf-8"))
            instance = json.loads((INVALID / name).read_text(encoding="utf-8"))
            validator = Draft202012Validator(schema, format_checker=FormatChecker())
            with self.subTest(fixture=name):
                self.assertTrue(list(validator.iter_errors(instance)))


if __name__ == "__main__":
    unittest.main()
