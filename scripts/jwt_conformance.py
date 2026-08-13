#!/usr/bin/env python3
"""Validate JWT fixtures and run black-box CLI interoperability checks.

Only the Python standard library is used. The oracle independently implements
base64url, HMAC signing, protected-header inspection, and compact verification.
It never imports or calls MoonBit code when validating expected fixture values.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import hashlib
import hmac
import json
import pathlib
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[1]
JWT_VECTORS = ROOT / "tests" / "conformance" / "jwt_vectors.json"
CRYPTO_VECTORS = ROOT / "tests" / "conformance" / "crypto_vectors.json"
REJECTION_CASES = ROOT / "tests" / "conformance" / "rejection_cases.json"
JSON = Any
ALGORITHMS: dict[str, Any] = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}


class ConformanceError(ValueError):
    """Fixture or implementation behavior violates the conformance contract."""


@dataclasses.dataclass(frozen=True)
class JwtVector:
    vector_id: str
    algorithm: str
    header_json: str
    claims_json: str
    secret: str
    token: str


@dataclasses.dataclass
class Result:
    vector_id: str
    operation: str
    passed: bool
    duration_ms: float
    error: str | None = None

    def as_json(self) -> dict[str, JSON]:
        return dataclasses.asdict(self)


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    if not isinstance(value, str):
        raise ConformanceError("base64url input must be a string")
    if any(character not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for character in value):
        raise ConformanceError("base64url input contains a non-URL-safe character")
    if len(value) % 4 == 1:
        raise ConformanceError("base64url input has impossible length")
    padding = "=" * ((4 - len(value) % 4) % 4)
    try:
        decoded = base64.urlsafe_b64decode(value + padding)
    except (ValueError, base64.binascii.Error) as exc:
        raise ConformanceError("invalid base64url encoding") from exc
    if b64url_encode(decoded) != value:
        raise ConformanceError("noncanonical base64url encoding")
    return decoded


def compact_sign(algorithm: str, header_json: str, claims_json: str, secret: str) -> str:
    digest = ALGORITHMS.get(algorithm)
    if digest is None:
        raise ConformanceError(f"unsupported algorithm: {algorithm}")
    header_segment = b64url_encode(header_json.encode("utf-8"))
    claims_segment = b64url_encode(claims_json.encode("utf-8"))
    signing_input = f"{header_segment}.{claims_segment}"
    signature = hmac.new(secret.encode("utf-8"), signing_input.encode("ascii"), digest).digest()
    return f"{signing_input}.{b64url_encode(signature)}"


def decode_json_segment(segment: str, name: str) -> Mapping[str, JSON]:
    try:
        value = json.loads(b64url_decode(segment).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConformanceError(f"{name} is not UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise ConformanceError(f"{name} must be a JSON object")
    return value


def compact_verify(token: str, secret: str) -> tuple[Mapping[str, JSON], Mapping[str, JSON]]:
    parts = token.split(".")
    if len(parts) != 3:
        raise ConformanceError("token must have exactly three segments")
    header = decode_json_segment(parts[0], "header")
    claims = decode_json_segment(parts[1], "claims")
    algorithm = header.get("alg")
    if not isinstance(algorithm, str) or algorithm not in ALGORITHMS:
        raise ConformanceError("unsupported protected algorithm")
    if header.get("b64") is False:
        raise ConformanceError("unencoded payloads are unsupported")
    if header.get("crit") not in (None, []):
        raise ConformanceError("critical extensions are unsupported")
    expected = compact_sign(
        algorithm,
        json.dumps(header, ensure_ascii=False, separators=(",", ":")),
        json.dumps(claims, ensure_ascii=False, separators=(",", ":")),
        secret,
    ).split(".")[2]
    # Signing parsed JSON is safe for repository fixtures, whose stored JSON is
    # canonical. Also compare the original signing input to prevent accepting a
    # semantically equivalent but byte-different token.
    direct = hmac.new(
        secret.encode("utf-8"),
        f"{parts[0]}.{parts[1]}".encode("ascii"),
        ALGORITHMS[algorithm],
    ).digest()
    if not hmac.compare_digest(b64url_decode(parts[2]), direct):
        raise ConformanceError("invalid signature")
    if not expected:
        raise ConformanceError("oracle produced empty signature")
    return header, claims


def require_object(value: JSON, where: str) -> Mapping[str, JSON]:
    if not isinstance(value, dict):
        raise ConformanceError(f"{where} must be an object")
    return value


def require_string(value: JSON, where: str) -> str:
    if not isinstance(value, str):
        raise ConformanceError(f"{where} must be a string")
    return value


def load_json(path: pathlib.Path) -> Mapping[str, JSON]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConformanceError(f"cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ConformanceError(f"invalid JSON in {path}: {exc}") from exc
    document = require_object(value, str(path))
    if document.get("schemaVersion") != 1:
        raise ConformanceError(f"{path}: schemaVersion must equal 1")
    return document


def load_jwt_vectors(path: pathlib.Path = JWT_VECTORS) -> list[JwtVector]:
    document = load_json(path)
    cases = document.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ConformanceError("jwt vectors require a non-empty cases array")
    vectors: list[JwtVector] = []
    seen: set[str] = set()
    for index, raw_value in enumerate(cases):
        where = f"cases[{index}]"
        raw = require_object(raw_value, where)
        vector_id = require_string(raw.get("id"), f"{where}.id")
        if vector_id in seen:
            raise ConformanceError(f"duplicate JWT vector id: {vector_id}")
        seen.add(vector_id)
        algorithm = require_string(raw.get("algorithm"), f"{where}.algorithm")
        if algorithm not in ALGORITHMS:
            raise ConformanceError(f"{where}: unsupported algorithm {algorithm}")
        vector = JwtVector(
            vector_id,
            algorithm,
            require_string(raw.get("headerJson"), f"{where}.headerJson"),
            require_string(raw.get("claimsJson"), f"{where}.claimsJson"),
            require_string(raw.get("secretUtf8"), f"{where}.secretUtf8"),
            require_string(raw.get("token"), f"{where}.token"),
        )
        try:
            header = json.loads(vector.header_json)
            claims = json.loads(vector.claims_json)
        except json.JSONDecodeError as exc:
            raise ConformanceError(f"{where}: invalid stored JSON") from exc
        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise ConformanceError(f"{where}: header and claims must be objects")
        if header.get("alg") != algorithm:
            raise ConformanceError(f"{where}: header algorithm mismatch")
        expected = compact_sign(algorithm, vector.header_json, vector.claims_json, vector.secret)
        if not hmac.compare_digest(expected, vector.token):
            raise ConformanceError(f"{where}: token does not match independent oracle")
        compact_verify(vector.token, vector.secret)
        vectors.append(vector)
    return vectors


def validate_crypto_vectors(path: pathlib.Path = CRYPTO_VECTORS) -> int:
    document = load_json(path)
    checked = 0
    hash_cases = document.get("hashCases")
    hmac_cases = document.get("hmacCases")
    if not isinstance(hash_cases, list) or not isinstance(hmac_cases, list):
        raise ConformanceError("crypto vectors need hashCases and hmacCases arrays")
    for index, raw_value in enumerate(hash_cases):
        raw = require_object(raw_value, f"hashCases[{index}]")
        message = require_string(raw.get("messageUtf8"), "messageUtf8").encode("utf-8")
        for name, digest in (("sha256", hashlib.sha256), ("sha384", hashlib.sha384), ("sha512", hashlib.sha512)):
            expected = require_string(raw.get(name), name)
            if not hmac.compare_digest(digest(message).hexdigest(), expected):
                raise ConformanceError(f"hashCases[{index}].{name} mismatch")
            checked += 1
    for index, raw_value in enumerate(hmac_cases):
        raw = require_object(raw_value, f"hmacCases[{index}]")
        key = require_string(raw.get("keyUtf8"), "keyUtf8").encode("utf-8")
        message = require_string(raw.get("messageUtf8"), "messageUtf8").encode("utf-8")
        for name, digest in (("sha256", hashlib.sha256), ("sha384", hashlib.sha384), ("sha512", hashlib.sha512)):
            expected = require_string(raw.get(name), name)
            actual = hmac.new(key, message, digest).hexdigest()
            if not hmac.compare_digest(actual, expected):
                raise ConformanceError(f"hmacCases[{index}].{name} mismatch")
            checked += 1
    return checked


def load_rejection_cases(path: pathlib.Path = REJECTION_CASES) -> list[Mapping[str, str]]:
    document = load_json(path)
    raw_cases = document.get("cases")
    if not isinstance(raw_cases, list) or not raw_cases:
        raise ConformanceError("rejection corpus requires cases")
    cases: list[Mapping[str, str]] = []
    seen: set[str] = set()
    for index, raw_value in enumerate(raw_cases):
        raw = require_object(raw_value, f"rejection cases[{index}]")
        case = {
            "id": require_string(raw.get("id"), "id"),
            "token": require_string(raw.get("token"), "token"),
            "secret": require_string(raw.get("secretUtf8"), "secretUtf8"),
            "error": require_string(raw.get("errorContains"), "errorContains"),
        }
        if case["id"] in seen:
            raise ConformanceError(f"duplicate rejection case id: {case['id']}")
        seen.add(case["id"])
        cases.append(case)
    return cases


def run_cli(command: Sequence[str], arguments: Sequence[str], timeout: float) -> str:
    completed = subprocess.run(
        [*command, *arguments],
        cwd=ROOT,
        text=True,
        encoding="utf-8",
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if completed.returncode != 0:
        raise ConformanceError(
            f"CLI exited {completed.returncode}: {completed.stderr[-1000:]}"
        )
    return completed.stdout.strip()


def run_black_box(vectors: Sequence[JwtVector], command: Sequence[str], timeout: float) -> list[Result]:
    results: list[Result] = []
    for vector in vectors:
        for operation, arguments in (
            ("verify", ["verify", vector.token, vector.secret]),
            ("decode", ["decode", vector.token]),
        ):
            started = time.perf_counter()
            error: str | None = None
            try:
                output = run_cli(command, arguments, timeout)
                value = json.loads(output)
                if not isinstance(value, dict):
                    raise ConformanceError("CLI output must be a JSON object")
                if operation == "verify":
                    if value.get("ok") is not True:
                        raise ConformanceError(f"verification failed: {value}")
                    if value.get("algorithm") != vector.algorithm:
                        raise ConformanceError("CLI reported wrong algorithm")
                else:
                    if value.get("header") != json.loads(vector.header_json):
                        raise ConformanceError("decoded header mismatch")
                    if value.get("claims") != json.loads(vector.claims_json):
                        raise ConformanceError("decoded claims mismatch")
            except (ConformanceError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
                error = str(exc)
            results.append(
                Result(
                    vector.vector_id,
                    operation,
                    error is None,
                    (time.perf_counter() - started) * 1000,
                    error,
                )
            )
    return results


def run_rejections(
    cases: Sequence[Mapping[str, str]], command: Sequence[str], timeout: float
) -> list[Result]:
    results: list[Result] = []
    for case in cases:
        started = time.perf_counter()
        error: str | None = None
        try:
            output = run_cli(command, ["verify", case["token"], case["secret"]], timeout)
            value = json.loads(output)
            if not isinstance(value, dict) or value.get("ok") is not False:
                raise ConformanceError(f"hostile token was accepted: {value}")
            detail = value.get("error")
            if not isinstance(detail, str) or case["error"] not in detail:
                raise ConformanceError(
                    f"expected error containing {case['error']!r}, got {detail!r}"
                )
        except (ConformanceError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
            error = str(exc)
        results.append(
            Result(
                case["id"],
                "reject",
                error is None,
                (time.perf_counter() - started) * 1000,
                error,
            )
        )
    return results


def write_report(path: pathlib.Path, results: Sequence[Result], crypto_checks: int) -> None:
    passed = sum(result.passed for result in results)
    document = {
        "schemaVersion": 1,
        "cryptoOracleChecks": crypto_checks,
        "summary": {"total": len(results), "passed": passed, "failed": len(results) - passed},
        "results": [result.as_json() for result in results],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("validate", help="validate crypto and JWT fixtures independently")
    run = sub.add_parser("run", help="run JWT vectors against a CLI")
    run.add_argument("--timeout", type=float, default=10.0)
    run.add_argument("--report", type=pathlib.Path)
    run.add_argument("command", nargs=argparse.REMAINDER)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        crypto_checks = validate_crypto_vectors()
        vectors = load_jwt_vectors()
        rejection_cases = load_rejection_cases()
    except ConformanceError as exc:
        print(f"conformance error: {exc}", file=sys.stderr)
        return 2
    if args.action == "validate":
        print(
            f"validated {crypto_checks} crypto checks, {len(vectors)} JWT vectors, "
            f"and {len(rejection_cases)} rejection cases"
        )
        return 0
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("run requires a CLI command after --", file=sys.stderr)
        return 2
    results = run_black_box(vectors, command, args.timeout)
    results.extend(run_rejections(rejection_cases, command, args.timeout))
    for result in results:
        mark = "PASS" if result.passed else "FAIL"
        suffix = "" if result.error is None else f" — {result.error}"
        print(f"[{mark}] {result.vector_id}/{result.operation} ({result.duration_ms:.1f} ms){suffix}")
    if args.report:
        write_report(args.report, results, crypto_checks)
        print(f"report: {args.report}")
    passed = sum(result.passed for result in results)
    print(f"summary: {passed}/{len(results)} black-box checks passed; {crypto_checks} oracle checks")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
