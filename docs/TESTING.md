# Testing Strategy

## Objectives

Testing must detect cryptographic mistakes, serialization ambiguity, policy regressions, and integration failures.
No single test layer is sufficient for a security-sensitive codec.
The project combines white-box MoonBit tests, independent Python oracles, fixtures, native CLI tests, and engineering audits.
Every release runs the same consolidated gate locally and in CI.

## Test layers

| Layer | Location | Primary purpose |
|---|---|---|
| unit | `*_wbtest.mbt` | function behavior and edge cases |
| conformance | `tests/conformance` | deterministic cross-language evidence |
| oracle | `scripts/jwt_conformance.py` | independent standard-library computation |
| Python unit | `tests/python` | fixture and audit tooling behavior |
| CLI smoke | `scripts/jwt_cli_smoke.sh` | native black-box command behavior |
| cross-target | `moon test --target all` | backend portability |
| release gate | `scripts/release_gate.sh` | reproducible integration decision |

## MoonBit unit tests

White-box tests sit beside production modules and may inspect package internals.
Test names describe observable behavior rather than implementation detail.
Positive tests establish supported behavior.
Negative tests establish fail-closed behavior.
Boundary tests cover the exact transition points for NumericDate and padding rules.
Regression tests preserve every security fix.

## Cryptographic vectors

Hash vectors cover SHA-256, SHA-384, and SHA-512.
HMAC vectors cover HS256, HS384, and HS512 primitives.
Messages include empty, short, multi-block, and padding-boundary inputs.
Keys include empty fixture keys, short keys, block-sized keys, and oversized keys.
Expected values are computed independently with Python `hashlib` and `hmac`.
The fixture count is audited so coverage cannot silently disappear.

## Compact JWT vectors

Deterministic vectors define algorithm, header, claims, secret, signing input, signature, and complete token.
The oracle validates fixture internal consistency before executing the library.
All supported algorithms appear in the corpus.
Claims exercise registered and custom fields.
Exact token comparisons catch serialization and signing-input changes.

## Hostile corpus

Rejection fixtures include malformed segment counts.
They include forbidden and noncanonical base64url encodings.
They include missing, unsupported, and confusing algorithms.
They include invalid JSON containers and critical extensions.
They include invalid or truncated signatures.
Each case states the behavior it protects.
The native CLI must reject every case with a nonzero status.

## Python tooling tests

Oracle tests validate parsing, signing, reports, and fixture invariants.
Audit tests validate file classification, line metrics, threshold checks, and rendering.
Tests use only the Python standard library.
Temporary files isolate malformed configuration cases.
Python bytecode generation is disabled in the release gate to keep the worktree clean.

## CLI tests

The smoke test builds or invokes the native CLI through MoonBit tooling.
It signs with HS256, HS384, and HS512.
It verifies generated tokens.
It decodes representative claims.
It runs the hostile corpus as true process-level inputs.
This catches argument parsing, exit status, and package wiring problems.

## Cross-target coverage

`moon test --target all` runs every supported backend selected by the toolchain.
Cryptographic results must remain byte-identical across targets.
Target-specific failures are release blockers.
Do not weaken tests based on the active local backend.
A target exclusion requires documented technical justification and follow-up ownership.

## Adding a test

1. State the invariant or previously observed failure.
2. Choose the lowest layer that exercises it faithfully.
3. Add an independent expected value when cryptography is involved.
4. Include both acceptance and rejection cases when defining a boundary.
5. Use deterministic data and fixed NumericDate values.
6. Avoid production secrets and live tokens.
7. Run formatting and the focused test.
8. Run the complete release gate before merging.

## Test quality rules

Tests must fail for the behavior they claim to protect.
Avoid catch-all success branches that conceal unexpected errors.
Prefer matching a stable `JwtError` category.
Do not compare secrets in failure messages.
Do not depend on wall-clock time or network access.
Do not mutate shared external state.
Keep fixture schema documented and validated.

## Commands

```sh
moon fmt --check
moon check --deny-warn
moon test --deny-warn
moon test --target all
python3 -m unittest discover -s tests/python -p 'test_*.py' -v
python3 scripts/jwt_conformance.py validate
python3 scripts/jwt_conformance.py run
bash scripts/jwt_cli_smoke.sh
./scripts/release_gate.sh
```

## Coverage review

A change to codec behavior needs canonical and hostile examples.
A change to an algorithm needs published or independently generated vectors.
A change to validation needs before, boundary, and after cases.
A change to errors needs category and message tests.
A change to tooling needs Python unit tests.
A change to command behavior needs black-box coverage.
A change to public API needs generated-interface review.

## Release evidence

CI uploads JSON and Markdown audit reports even when the gate fails.
Reports measure only files tracked by Git.
The baseline enforces commit, file, code, documentation, test, and vector floors.
Metrics are evidence of project breadth, not a substitute for review.
A passing report accompanies, but never overrides, functional test results.
