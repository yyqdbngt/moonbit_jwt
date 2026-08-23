# Changelog

## [Unreleased]

## [0.3.0] - 2026-08-24

### Added
- Typed `TokenBuilder`, registered-claims view, and protected-header builders.
- HS384 and HS512 typed signing, verification, validation, and known-answer coverage.
- Audience arrays, subject policy, required `exp`/`iat`, maximum age, and future-issuance checks.
- Token length and minimum HMAC secret length policy controls.
- Trusted in-memory key sets with exact protected `kid` lookup and per-key algorithm pins.
- Strict compact serialization model and typed decoded-claim accessors.
- Native sign, verify, and decode CLI with black-box smoke coverage.
- Independent Python crypto/JWT oracle, deterministic fixtures, and hostile token corpus.
- Tracked-file engineering audit with versioned evidence floors.
- Architecture, security, algorithms, validation, rotation, CLI, testing, conformance, development, review, release, API, and engineering documentation.
- Contribution, security-reporting, conduct, pull-request, and issue templates.

### Security
- Generic verification now binds cryptographic dispatch to the validated protected `alg`.
- Signature tags are compared through a centralized constant-time byte comparison.
- Base64url rejects padding, invalid length, forbidden characters, and noncanonical pad bits.
- Missing JSON members and wrong header/claims container types return structured errors.
- Unsupported critical JOSE extensions, `b64=false`, `none`, and asymmetric algorithm names fail closed.
- Registered claims use strict RFC-compatible JSON types rather than coercion.

### Changed
- The consolidated release gate now runs formatting, interface regeneration, static checks, build, default and cross-target tests, Python tests, independent conformance, native CLI tests, and evidence enforcement.
- CI uses minimal permissions, full history, concurrency cancellation, and retained evidence artifacts.
- Public errors distinguish claim type, missing claim, expiration, and future issuance failures.

### Fixed
- Signing honors the requested HMAC algorithm for every supported header.
- Generic verification no longer assumes HS256.
- Malformed and incomplete JSON cannot reach unchecked map indexing.
- SHA and HMAC padding boundaries have explicit regression vectors.

## [0.2.0]

### Fixed
- `validate()` no longer assumes HS256: it verifies using the token's declared
  HMAC algorithm, so HS384/HS512 tokens validate correctly.

### Added
- `ValidationOptions::with_algorithm()` pins the expected signing algorithm;
  tokens whose header `alg` differs (including `alg: none`) are rejected.

### Changed
- `validate()` now also checks that the token header is well-formed and carries
  a supported HMAC algorithm.

## [0.1.0]

### Added
- Initial JWT library: SHA256, HMAC-SHA256, Base64URL, JWT sign/verify (HS256).
