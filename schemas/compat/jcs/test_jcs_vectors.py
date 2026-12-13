import hashlib
import json
import pathlib
import unittest

from core_security_sdk import ContractError
from core_security_sdk.jcs import (
    CANONICALIZATION_ID,
    canonicalize_jcs,
    sha256_jcs,
    strict_jcs_loads,
)

VECTOR_PATH = pathlib.Path(__file__).resolve().parents[1] / "jcs-vectors.v1.json"


class JCSVectorCorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.corpus = json.loads(VECTOR_PATH.read_text(encoding="utf-8"))

    def test_corpus_identity(self):
        self.assertEqual(CANONICALIZATION_ID, "RFC8785")
        self.assertEqual(
            self.corpus["format"],
            "cybersecurity-research-engineering.jcs-vectors.v1",
        )
        self.assertEqual(self.corpus["canonicalization"], CANONICALIZATION_ID)

    def test_python_canonicalizer_matches_every_positive_vector_byte_for_byte(self):
        for vector in self.corpus["positive"]:
            with self.subTest(vector=vector["id"]):
                actual = canonicalize_jcs(vector["input"])
                self.assertEqual(actual, vector["canonical"].encode("utf-8"))
                self.assertEqual(hashlib.sha256(actual).hexdigest(), vector["sha256"])
                self.assertEqual(sha256_jcs(vector["input"]), vector["sha256"])

    def test_negative_vectors_are_rejected_before_hashing(self):
        for vector in self.corpus["negative"]:
            with self.subTest(vector=vector["id"]):
                with self.assertRaises(ContractError):
                    canonicalize_jcs(vector["input"])

    def test_rejects_invalid_utf8_and_lone_surrogates(self):
        for raw in (b'{"s":"\xff"}', r'{"s":"\ud800"}'):
            with self.subTest(raw=raw), self.assertRaises(ContractError):
                strict_jcs_loads(raw)

    def test_rejects_non_safe_integer_literals(self):
        for raw in ("9007199254740992", "-9007199254740992"):
            with self.subTest(raw=raw), self.assertRaises(ContractError):
                canonicalize_jcs(raw)

    def test_rejects_excessive_nesting(self):
        raw = "[" * 2000 + "0" + "]" * 2000
        with self.assertRaises(ContractError):
            canonicalize_jcs(raw)

    def test_rejects_overflowing_floats(self):
        with self.assertRaises(ContractError):
            canonicalize_jcs('{"n":1e400}')

    def test_rejects_invalid_input_types_and_limits(self):
        for raw in (None, 42, object()):
            with self.subTest(raw_type=type(raw).__name__), self.assertRaises(ContractError):
                canonicalize_jcs(raw)
        with self.assertRaises(ContractError):
            canonicalize_jcs("{}", max_bytes=0)


if __name__ == "__main__":
    unittest.main()
