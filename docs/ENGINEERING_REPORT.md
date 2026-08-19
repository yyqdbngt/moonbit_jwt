# Engineering Report

## Executive summary

The project has been expanded from a compact HMAC JWT implementation into a documented, tested, and auditable library.
The work preserves a narrow supported algorithm surface while strengthening parser behavior, signature dispatch, claim typing, validation policy, key rotation, command-line integration, and release evidence.
The result is designed for reviewability rather than feature count alone.

## Delivered capabilities

Typed protected headers support HS256, HS384, and HS512.
Typed token construction keeps the declared algorithm aligned with signing.
Strict compact parsing preserves the exact encoded signing input.
Canonical base64url decoding rejects ambiguous encodings.
Generic verification dispatches only through the validated protected algorithm.
Constant-time tag comparison is centralized.
Typed registered claims cover issuer, subject, audience, expiration, not-before, issued-at, and JWT ID.
Validation policy covers identity, time, size, freshness, and secret-length controls.
Trusted key sets support exact `kid` resolution and algorithm pinning.
A native CLI provides sign, verify, and decode commands.

## Security improvements

Missing JSON members no longer trigger unchecked map access.
Header and payload containers must be JSON objects.
Unsupported critical JOSE extensions fail closed.
`none`, asymmetric algorithms, aliases, and case variants fail closed.
Signature verification checks the correct tag length and all bytes.
Algorithm confusion is constrained at header, verifier, policy, and key layers.
Wrong registered claim types are rejected rather than coerced.
Oversized compact tokens can be rejected before decoding.
Weak secrets can be rejected by application policy.

## Verification evidence

MoonBit white-box tests cover codecs, hashes, HMAC, JOSE, compact grammar, builders, decoding, verification, policy, keys, and errors.
Independent crypto fixtures compute three hash and three HMAC families through Python standard-library primitives.
Deterministic compact JWT fixtures cover every supported algorithm.
A hostile corpus exercises malformed and downgrade-oriented input.
The native CLI executes positive and negative cases as a black box.
Python unit tests protect the oracle and project audit.
All supported MoonBit targets run in the release gate.

## Engineering controls

Formatting is enforced.
Warnings fail static checks and tests.
Generated public interfaces are regenerated and diff-checked.
CI runs with read-only contents permission.
Full Git history is checked out for history-derived evidence.
Superseded workflow runs are cancelled.
Machine-readable and reviewer-friendly evidence artifacts are retained.
Dependency updates for workflow actions are monitored.

## Documentation set

Architecture identifies components and trust boundaries.
The security model states guarantees, assumptions, and deployment controls.
Algorithm support documents exact names, tags, and key recommendations.
Validation explains policy semantics and time boundaries.
Key rotation covers normal overlap and emergency compromise.
The CLI reference distinguishes verification from unauthenticated decoding.
Testing and conformance documents define evidence sources.
Development and review guides standardize contributions.
Release documentation defines a reproducible gate and publication sequence.

## Compatibility

Existing HS256 construction and verification remain supported.
HS384 and HS512 receive equivalent typed flows and validation.
Strict decoding may reject malformed inputs that older revisions normalized.
Generic verification now honors the protected algorithm instead of assuming one primitive.
Registered claim type errors are more precise.
Applications can adopt stricter policy incrementally through builder methods.

## Design constraints

The package intentionally provides no encryption.
It intentionally performs no remote key discovery.
It intentionally supports no asymmetric algorithms.
It intentionally keeps revocation and replay state in application infrastructure.
These constraints minimize hidden authority and algorithm-confusion risk.

## Metrics methodology

The audit enumerates files through `git ls-files`.
Ignored build output and local secrets cannot inflate metrics.
MoonBit source, tests, examples, Python tooling, documentation, CI, fixtures, and interfaces are categorized separately.
Commit and contributor values come from Git history.
Test declarations and fixture cases are counted from tracked content.
Thresholds live in a versioned JSON baseline.

## Residual responsibilities

Applications must generate and store strong secrets.
Applications must select issuer, audience, subject, and lifetime policy.
Applications must prevent credentials from entering logs.
Applications must operate rotation and compromise procedures.
Applications must use transport security and rate controls.
Applications must not confuse decoded data with authenticated claims.

## Review conclusion

The implementation now has explicit boundaries from raw compact input through authenticated claim policy.
Every supported algorithm has construction, verification, independent vectors, and black-box coverage.
Operational documentation matches the library's intentionally narrow scope.
The consolidated release gate provides one reproducible decision for maintainers and CI.
