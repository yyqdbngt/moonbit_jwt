from __future__ import annotations

import importlib.util
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "jwt_conformance", ROOT / "scripts" / "jwt_conformance.py"
)
assert SPEC is not None and SPEC.loader is not None
oracle = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = oracle
SPEC.loader.exec_module(oracle)


class Base64UrlTests(unittest.TestCase):
    def test_empty_round_trip(self) -> None:
        self.assertEqual(oracle.b64url_decode(oracle.b64url_encode(b"")), b"")

    def test_binary_round_trip(self) -> None:
        value = bytes(range(256))
        self.assertEqual(oracle.b64url_decode(oracle.b64url_encode(value)), value)

    def test_uses_no_padding(self) -> None:
        self.assertNotIn("=", oracle.b64url_encode(b"f"))

    def test_rejects_padding(self) -> None:
        with self.assertRaises(oracle.ConformanceError):
            oracle.b64url_decode("Zg==")

    def test_rejects_standard_alphabet(self) -> None:
        with self.assertRaises(oracle.ConformanceError):
            oracle.b64url_decode("+w")

    def test_rejects_impossible_length(self) -> None:
        with self.assertRaises(oracle.ConformanceError):
            oracle.b64url_decode("A")

    def test_rejects_noncanonical_pad_bits(self) -> None:
        with self.assertRaises(oracle.ConformanceError):
            oracle.b64url_decode("Zh")


class SigningTests(unittest.TestCase):
    def test_each_algorithm_signs_and_verifies(self) -> None:
        for algorithm in oracle.ALGORITHMS:
            with self.subTest(algorithm=algorithm):
                header = json.dumps({"alg": algorithm}, separators=(",", ":"))
                token = oracle.compact_sign(algorithm, header, "{}", "secret")
                parsed_header, claims = oracle.compact_verify(token, "secret")
                self.assertEqual(parsed_header["alg"], algorithm)
                self.assertEqual(claims, {})

    def test_wrong_secret_fails(self) -> None:
        token = oracle.compact_sign("HS256", '{"alg":"HS256"}', "{}", "one")
        with self.assertRaisesRegex(oracle.ConformanceError, "signature"):
            oracle.compact_verify(token, "two")

    def test_unknown_algorithm_fails_signing(self) -> None:
        with self.assertRaisesRegex(oracle.ConformanceError, "unsupported"):
            oracle.compact_sign("none", '{"alg":"none"}', "{}", "secret")

    def test_unknown_algorithm_fails_verification(self) -> None:
        token = oracle.b64url_encode(b'{"alg":"none"}') + ".e30."
        with self.assertRaisesRegex(oracle.ConformanceError, "algorithm"):
            oracle.compact_verify(token, "secret")

    def test_critical_extension_fails(self) -> None:
        header = '{"alg":"HS256","crit":["x"],"x":true}'
        token = oracle.compact_sign("HS256", header, "{}", "secret")
        with self.assertRaisesRegex(oracle.ConformanceError, "critical"):
            oracle.compact_verify(token, "secret")

    def test_unencoded_payload_fails(self) -> None:
        header = '{"alg":"HS256","b64":false}'
        token = oracle.compact_sign("HS256", header, "{}", "secret")
        with self.assertRaisesRegex(oracle.ConformanceError, "unencoded"):
            oracle.compact_verify(token, "secret")

    def test_non_object_header_fails(self) -> None:
        token = oracle.compact_sign("HS256", '[]', "{}", "secret")
        with self.assertRaisesRegex(oracle.ConformanceError, "object"):
            oracle.compact_verify(token, "secret")

    def test_non_object_claims_fail(self) -> None:
        token = oracle.compact_sign("HS256", '{"alg":"HS256"}', "[]", "secret")
        with self.assertRaisesRegex(oracle.ConformanceError, "object"):
            oracle.compact_verify(token, "secret")


class FixtureTests(unittest.TestCase):
    def test_repository_jwt_vectors_validate(self) -> None:
        vectors = oracle.load_jwt_vectors()
        self.assertGreaterEqual(len(vectors), 9)
        self.assertEqual(len({vector.vector_id for vector in vectors}), len(vectors))

    def test_repository_crypto_vectors_validate(self) -> None:
        self.assertGreaterEqual(oracle.validate_crypto_vectors(), 40)

    def test_repository_rejections_validate(self) -> None:
        cases = oracle.load_rejection_cases()
        self.assertGreaterEqual(len(cases), 10)

    def write(self, document: object) -> pathlib.Path:
        temporary = tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False
        )
        with temporary:
            json.dump(document, temporary)
        path = pathlib.Path(temporary.name)
        self.addCleanup(path.unlink, missing_ok=True)
        return path

    def test_wrong_schema_version_fails(self) -> None:
        path = self.write({"schemaVersion": 2, "cases": []})
        with self.assertRaisesRegex(oracle.ConformanceError, "schemaVersion"):
            oracle.load_json(path)

    def test_duplicate_vector_id_fails(self) -> None:
        case = {
            "id": "same",
            "algorithm": "HS256",
            "headerJson": '{"alg":"HS256"}',
            "claimsJson": "{}",
            "secretUtf8": "secret",
            "token": oracle.compact_sign("HS256", '{"alg":"HS256"}', "{}", "secret"),
        }
        path = self.write({"schemaVersion": 1, "cases": [case, case]})
        with self.assertRaisesRegex(oracle.ConformanceError, "duplicate"):
            oracle.load_jwt_vectors(path)

    def test_fixture_token_mismatch_fails(self) -> None:
        case = {
            "id": "bad",
            "algorithm": "HS256",
            "headerJson": '{"alg":"HS256"}',
            "claimsJson": "{}",
            "secretUtf8": "secret",
            "token": "aaa.bbb.ccc",
        }
        path = self.write({"schemaVersion": 1, "cases": [case]})
        with self.assertRaisesRegex(oracle.ConformanceError, "oracle"):
            oracle.load_jwt_vectors(path)

    def test_fixture_header_algorithm_mismatch_fails(self) -> None:
        case = {
            "id": "bad-alg",
            "algorithm": "HS512",
            "headerJson": '{"alg":"HS256"}',
            "claimsJson": "{}",
            "secretUtf8": "secret",
            "token": "aaa.bbb.ccc",
        }
        path = self.write({"schemaVersion": 1, "cases": [case]})
        with self.assertRaisesRegex(oracle.ConformanceError, "algorithm mismatch"):
            oracle.load_jwt_vectors(path)


class ReportTests(unittest.TestCase):
    def test_report_summarizes_pass_and_failure(self) -> None:
        results = [
            oracle.Result("one", "verify", True, 1.0),
            oracle.Result("two", "verify", False, 2.0, "bad"),
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "nested" / "report.json"
            oracle.write_report(path, results, 42)
            document = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(document["cryptoOracleChecks"], 42)
        self.assertEqual(document["summary"], {"total": 2, "passed": 1, "failed": 1})


if __name__ == "__main__":
    unittest.main()
