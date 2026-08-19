# Reviewer Playbook

## Review objective

A review should establish that the change is correct, secure, interoperable, maintainable, and evidenced.
Line count and test count are supporting signals, not substitutes for understanding behavior.
Security-sensitive changes require tracing attacker-controlled input from entry point to final decision.

## First pass

Read the commit sequence before individual diffs.
Confirm each commit has one coherent purpose.
Identify public API, token-format, algorithm, policy, and operational changes.
Read updated documentation alongside implementation.
Check that generated interfaces represent the intended surface.
Confirm no secrets or build artifacts entered the tree.

## Parsing review

Verify segment counts before indexing.
Verify base64url accepts only the URL-safe unpadded alphabet.
Verify impossible lengths and noncanonical pad bits fail.
Verify UTF-8 and JSON failures become structured errors.
Verify header and claims containers must be objects.
Verify missing members do not trigger aborts.
Verify resource limits are applied before expensive work.

## JOSE review

Require an exact supported algorithm name.
Reject `none` and asymmetric names in the HMAC package.
Reject unknown critical extensions.
Reject `b64=false` unless detached payload support is explicitly designed.
Ensure protected header fields, not unprotected input, choose verification behavior.
Ensure algorithm pinning fails on mismatch.

## Cryptography review

Trace the exact signing-input bytes.
Confirm HMAC key normalization follows the relevant block size.
Confirm padding boundary logic for each SHA family.
Confirm the full expected tag length is required.
Confirm comparison processes all bytes without early exit.
Confirm independent known-answer vectors cover the changed primitive.
Do not accept roundtrip-only evidence for cryptographic code.

## Claims review

Verify registered claim types are strict.
Verify `aud` handles both string and string-array forms.
Verify expiration and not-before boundaries are intentional.
Verify future issued-at handling includes only configured leeway.
Verify maximum age requires issued-at.
Verify exact issuer, audience, and subject matching.
Verify claim policy executes only after signature success.

## Key management review

Treat `kid` as attacker-controlled metadata.
Confirm resolution is an exact lookup in a trusted set.
Confirm no path, URL, SQL, or shell interpretation occurs.
Confirm unknown keys fail without broad retry.
Confirm key algorithm pins prevent confusion.
Review rotation overlap and removal procedures when deployment behavior changes.

## API review

Distinguish decode, verify, and validate in names and docs.
Prefer typed builders for secure construction.
Ensure errors remain actionable without leaking secrets.
Check backward compatibility against generated interfaces.
Require a migration note for intentional breaking changes.
Confirm examples use safe defaults.

## Test review

Map every changed invariant to at least one test.
Look for positive, negative, and boundary cases.
Ensure the test would fail before the fix.
Confirm expected values come from an independent source where needed.
Review hostile inputs for nearby bypass variants.
Check all supported algorithms and targets.
Review tooling tests when fixtures or audit logic change.

## CI review

Actions should be pinned to stable major versions.
Workflow permissions should be minimal.
Full Git history must be available when commit metrics are enforced.
Concurrency should cancel superseded branch work.
The workflow should call the same release gate used locally.
Evidence artifacts should upload even after failure.
No secret is required to test public fixtures.

## Documentation review

Check README navigation and quick-start accuracy.
Check security claims against actual behavior.
Check algorithm and key-size tables.
Check error and boundary semantics.
Check operational rotation and release instructions.
Reject filler written solely to satisfy a metric.

## Release review

Run the complete gate from a clean worktree.
Confirm all thresholds pass.
Confirm the version and changelog agree.
Confirm the commit history is ordered and attributable.
Confirm the repository branch matches the reviewed revision.
Confirm the bundle or tag can reconstruct the source.
Record toolchain versions in release evidence.

## Questions to ask

- What attacker-controlled value reaches this branch?
- What happens on missing, empty, oversized, or wrong-typed input?
- Can a token choose a weaker algorithm or different key class?
- Is decoded data accidentally treated as authenticated?
- Is the time boundary one second earlier or later than intended?
- Would this behavior agree with an independent implementation?
- Can the failure path leak a secret or token?
- Does every supported target behave identically?
- Is the new public API hard to misuse?
- Can operations rotate or revoke the related key safely?

## Approval standard

Approve only when implementation, tests, docs, and operational impact agree.
Request changes for ambiguous trust boundaries even if tests pass.
Escalate cryptographic design changes for specialist review.
Prefer a smaller secure surface over speculative flexibility.
