# Conformance Fixtures

## Purpose

The conformance suite compares MoonBit behavior with independently computed standard-library results.
It guards against implementations whose signer and verifier agree with each other but disagree with the standards.
Fixtures are deterministic, reviewable, and safe to publish.
They never contain production keys or user tokens.

## Files

`crypto_vectors.json` contains hash and HMAC known-answer inputs.
`jwt_vectors.json` contains complete compact JWT examples.
`rejection_cases.json` contains inputs that every supported interface must reject.
`jwt_conformance.py` validates schemas and computes independent expectations.
`jwt_cli_smoke.sh` connects those cases to the native MoonBit executable.

## Crypto schema

Each hash case has a name and message representation.
Each HMAC case has a name, key, and message representation.
Expected SHA-256, SHA-384, and SHA-512 values are recorded.
Expected HMAC-SHA-256, HMAC-SHA-384, and HMAC-SHA-512 values are recorded.
Hex is lowercase and has an even number of characters.
UTF-8 fields make short human-readable cases easy to review.

## JWT schema

Each JWT case identifies the supported algorithm.
It records the protected header as a JSON object.
It records claims as a JSON object.
It records a test-only secret.
It records exact encoded segments, signing input, signature, and compact token.
The oracle recomputes every derived value.
Any inconsistent field fails fixture validation.

## Rejection schema

Each rejection case has a stable name.
It contains one complete compact input.
It explains the violated invariant.
Cases are expected to fail, not to produce a particular diagnostic string.
This keeps security behavior stable while allowing error context to improve.

## Independent computation

Python uses `base64.urlsafe_b64encode` with padding removal.
It uses `hashlib` for SHA functions.
It uses `hmac` for authentication tags.
JSON is serialized deterministically for generated vectors.
The oracle does not import or call MoonBit code when calculating expectations.
Only after validation does black-box execution invoke the CLI.

## Validation command

```sh
python3 scripts/jwt_conformance.py validate
```

This checks fixture schemas.
It recomputes all cryptographic values.
It verifies compact segment relationships.
It verifies case names are unique.
It rejects unsupported algorithms and malformed encodings.
Run it after editing any fixture.

## Execution command

```sh
python3 scripts/jwt_conformance.py run
```

This reports the independent check totals.
When CLI integration is configured by the smoke script, the same corpus exercises MoonBit commands.
A nonzero status is a release failure.
The output is intentionally concise enough for CI logs.

## Adding crypto cases

Choose a message that exercises a missing length or encoding boundary.
Choose a key that exercises HMAC normalization when applicable.
Compute expected values with the oracle.
Give the case a descriptive stable name.
Review byte encoding carefully.
Run Python unit tests and the full release gate.

## Adding JWT cases

Use one of the three supported exact algorithm names.
Keep JSON values deterministic and standards-conformant.
Use a clearly test-only secret.
Generate all encoded and cryptographic fields from one independent script.
Add or update a MoonBit regression test when the case represents a bug.
Do not replace older cases merely to keep the count unchanged.

## Adding rejection cases

Minimize the token while preserving the rejected property.
State whether the violation concerns grammar, encoding, JOSE, JSON, or signature.
Ensure the case reaches the intended boundary.
Avoid cases that depend on one shell's quoting behavior.
Verify a nearby valid control still passes.

## Review rules

Fixture changes require the same scrutiny as source changes.
Expected values must not be copied from the implementation under test.
Removing a case requires documented justification.
Case-count floors prevent accidental corpus shrinkage.
Duplicate cases should be consolidated only when their protected invariants are identical.
New JOSE features require both acceptance and downgrade/confusion rejection cases.

## Troubleshooting

A schema failure usually indicates a missing or wrong-typed field.
A digest mismatch indicates changed bytes or an incorrect expected value.
A token mismatch can indicate JSON ordering, base64url, or signing-input differences.
A CLI-only mismatch can indicate argument parsing or native target behavior.
Run `validate` before `run` to separate fixture errors from implementation errors.
Use test-only data in any diagnostic reproduction.

## Evidence totals

The engineering audit counts three digest checks for every hash case.
It counts three MAC checks for every HMAC case.
It counts JWT and rejection cases separately.
These totals are minimum evidence floors.
Passing counts do not imply correctness unless the oracle and MoonBit executions also pass.
