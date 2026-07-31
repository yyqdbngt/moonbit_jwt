# Changelog

## [Unreleased]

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
