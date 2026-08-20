# Contributing

Thank you for improving `moonbit_jwt`.
Contributions are reviewed for correctness, interoperability, security, tests, documentation, and operational impact.

## Before starting

Search existing issues and pull requests.
For a large API or algorithm change, open a design issue first.
Report suspected vulnerabilities through the private process in `SECURITY.md`, not a public issue.
Never submit production keys, live tokens, user data, or other secrets.

## Environment

Install the current MoonBit toolchain, Python 3.9 or newer, Git, and a POSIX shell.
Clone the repository and read `AGENTS.md` plus `docs/DEVELOPMENT.md`.
Confirm the baseline passes before editing:

```sh
./scripts/release_gate.sh
```

## Change design

Keep decoding, verification, and validation distinct.
Treat every token field as attacker-controlled until signature verification succeeds.
Use exact algorithm and claim matching.
Prefer typed APIs and structured `JwtError` results.
Do not add remote key lookup or hidden I/O to the core package.
Discuss new key types and cryptographic algorithms before implementation.

## Tests

Add a regression test for every bug fix.
Add positive, negative, and boundary tests for new behavior.
Use fixed times and test-only secrets.
Use independent expected values for cryptographic changes.
Update conformance and hostile fixtures when format behavior changes.
Run default and all-target MoonBit tests.
Run Python tooling tests and native CLI smoke tests.

## Documentation

Update API and security documentation with user-visible behavior.
Add a changelog entry.
Keep examples deterministic and explicit about authentication boundaries.
Regenerate public interfaces with `moon info`.
Review generated `.mbti` changes rather than editing them by hand.

## Commits

Create small coherent commits.
Use conventional subjects such as `feat:`, `fix:`, `test:`, `docs:`, `refactor:`, `ci:`, or `chore:`.
Write imperative, specific subjects.
Explain security invariants in the body when needed.
Use your real configured author identity.
Do not mix unrelated formatting or generated files into a behavioral commit.

## Pull requests

Complete the pull request template.
Describe the problem and chosen approach.
List security and compatibility implications.
Include the commands and results used for verification.
Keep the branch current without rewriting other contributors' published commits.
Respond to review with follow-up commits until the change is approved.

## Required gate

The following command must pass from a clean worktree:

```sh
./scripts/release_gate.sh
```

The gate checks formatting, generated interfaces, warnings, build, all test targets, Python tooling, independent conformance, the native CLI, and engineering evidence.
CI runs the same command.

## Review expectations

Reviewers may request smaller APIs, stricter failure behavior, independent vectors, migration notes, or operational documentation.
A high test count does not replace evidence that tests reach the intended boundary.
A passing audit does not replace security review.
Public API compatibility is assessed through generated interfaces and documented behavior.

## License

By contributing, you agree that your contribution is licensed under the repository's MIT License.
