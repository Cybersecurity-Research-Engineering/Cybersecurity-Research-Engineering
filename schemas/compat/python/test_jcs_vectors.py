import hashlib
import json
import pathlib
import unittest


VECTOR_PATH = pathlib.Path(__file__).resolve().parents[1] / "jcs-vectors.v1.json"


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object member: {key!r}")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError(f"non-JSON numeric constant: {value}")


def _reject_surrogates(value):
    if isinstance(value, str):
        if any(0xD800 <= ord(char) <= 0xDFFF for char in value):
            raise ValueError("lone surrogate is not valid Unicode scalar data")
    elif isinstance(value, list):
        for item in value:
            _reject_surrogates(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            _reject_surrogates(key)
            _reject_surrogates(item)


def _strict_json_loads(source):
    value = json.loads(
        source,
        object_pairs_hook=_unique_object,
        parse_constant=_reject_constant,
    )
    _reject_surrogates(value)
    return value


class JCSVectorCorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.corpus = json.loads(VECTOR_PATH.read_text(encoding="utf-8"))

    def test_corpus_has_expected_protocol_identity(self):
        self.assertEqual(
            self.corpus["format"],
            "cybersecurity-research-engineering.jcs-vectors.v1",
        )
        self.assertEqual(self.corpus["canonicalization"], "RFC8785")
        self.assertGreaterEqual(len(self.corpus["positive"]), 7)
        self.assertGreaterEqual(len(self.corpus["negative"]), 6)

    def test_positive_inputs_and_canonical_outputs_are_json(self):
        for vector in self.corpus["positive"]:
            with self.subTest(vector=vector["id"]):
                _strict_json_loads(vector["input"])
                _strict_json_loads(vector["canonical"])

    def test_positive_canonical_sha256_digests(self):
        for vector in self.corpus["positive"]:
            with self.subTest(vector=vector["id"]):
                expected = hashlib.sha256(
                    vector["canonical"].encode("utf-8")
                ).hexdigest()
                self.assertEqual(vector["sha256"], expected)

    def test_negative_inputs_are_rejected_by_strict_json_gate(self):
        for vector in self.corpus["negative"]:
            with self.subTest(vector=vector["id"]):
                with self.assertRaises((ValueError, json.JSONDecodeError)):
                    _strict_json_loads(vector["input"])


if __name__ == "__main__":
    unittest.main()
