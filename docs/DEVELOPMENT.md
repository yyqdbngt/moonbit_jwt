# Development Guide

## Prerequisites

Install the current stable MoonBit toolchain.
Install Python 3.9 or newer for verification tooling.
Install Git and a POSIX shell.
No third-party Python packages are required.
The library itself has no FFI dependency.

## Clone and inspect

```sh
git clone https://github.com/yyqdbngt/moonbit_jwt.git
cd moonbit_jwt
moon version
python3 --version
git status --short --branch
```

Read `AGENTS.md` before running commands in an automated environment.
Keep local credentials outside the repository.
Do not commit `_build`, environment files, tokens, or keys.

## Repository layout

Production MoonBit modules live at the repository root.
White-box tests use the `_wbtest.mbt` suffix.
The native command package lives in `cmd/jwt-cli`.
Automation lives in `scripts`.
Independent fixtures live in `tests/conformance`.
Python unit tests live in `tests/python`.
Design and operations documents live in `docs`.
Community health files live in `.github`.

## Daily workflow

1. Update the main branch.
2. Create a focused working branch.
3. Reproduce the behavior with a test.
4. Make the smallest coherent implementation change.
5. Run `moon fmt`.
6. Run focused tests while iterating.
7. Regenerate public interface metadata.
8. Run the complete release gate.
9. Review the diff and generated evidence.
10. Commit with an accurate conventional subject.

## Formatting

```sh
moon fmt
moon fmt --check
```

Formatting changes should be intentional and scoped.
Avoid mixing broad formatting with semantic behavior changes.
The release gate checks formatting before compilation and tests.

## Static checks and tests

```sh
moon check --deny-warn
moon test --deny-warn
moon test --target all
```

Warnings are treated as failures.
All supported targets must agree.
Never delete or weaken a test merely to obtain a green build.
When fixing a regression, commit the failing test and fix as coherent reviewable work.

## Generated interfaces

```sh
moon info
```

Review every `.mbti` difference as a public API change.
Commit generated interface updates with the source change or as an explicit release metadata commit.
The release gate verifies regeneration leaves no diff.
Do not hand-edit generated interface files.

## Python verification

```sh
python3 -m unittest discover -s tests/python -p 'test_*.py' -v
python3 scripts/jwt_conformance.py validate
python3 scripts/jwt_conformance.py run
python3 scripts/project_audit.py --check
```

The Python tools use only tracked fixtures.
They should not write bytecode or modify source during the gate.
Keep their outputs deterministic for CI comparison.

## Commit design

Use one logical change per commit.
Choose prefixes such as `feat`, `fix`, `test`, `docs`, `refactor`, `ci`, and `chore`.
Write subjects in imperative present tense.
Explain security invariants in the body when the diff alone is insufficient.
Do not fabricate authorship or rewrite shared history without repository-owner approval.

## Source design

Prefer typed enums and structs over loosely related strings.
Return `Result` for attacker-controlled parse failures.
Keep decode, verify, and validate semantics visibly distinct.
Avoid hidden I/O in cryptographic or key-resolution code.
Use one constant-time helper for secret-derived comparisons.
Document public functions with caller-visible security implications.

## Test design

Use fixed times rather than the wall clock.
Use published or independently generated cryptographic expectations.
Name rejected behavior explicitly.
Match precise error categories where part of the contract.
Add target-independent assertions.
Never use live production credentials as fixtures.

## Documentation design

Update user-facing guides with every public API change.
Keep examples compilable and security defaults explicit.
Separate guarantees from recommendations.
Link detailed guides from the README.
Record release-impacting changes in the changelog.

## Complete gate

```sh
./scripts/release_gate.sh
```

This is the authoritative local release decision.
It checks tools, format, interfaces, compilation, targets, Python tools, conformance, CLI behavior, and evidence floors.
A contributor should not open a pull request with a failing phase.

## Getting help

Use a GitHub issue for reproducible bugs and feature proposals.
Use the private security channel for suspected vulnerabilities.
Include the MoonBit version, target, revision, minimal input, expected result, and actual result.
Redact all credentials before sharing diagnostics.
