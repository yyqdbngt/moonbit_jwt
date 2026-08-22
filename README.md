# moonbit_jwt

[![CI](https://github.com/yyqdbngt/moonbit_jwt/actions/workflows/ci.yml/badge.svg)](https://github.com/yyqdbngt/moonbit_jwt/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A pure MoonBit implementation of compact JSON Web Tokens using HMAC SHA-256, SHA-384, and SHA-512.
The package provides strict codecs, typed construction, constant-time verification, registered-claim validation, trusted key rotation, a native CLI, independent conformance vectors, and a reproducible release gate.

## Security posture

JWT payloads are encoded, not encrypted.
Use `decode` only for inspection and `validate` for authentication decisions.
The verifier accepts exactly `HS256`, `HS384`, and `HS512`; `none`, asymmetric algorithms, aliases, unsupported critical extensions, padded base64url, and noncanonical encodings fail closed.
Read [Security Model](docs/SECURITY_MODEL.md) before production use.

## Features

- Pure MoonBit SHA-256, SHA-384, SHA-512 and HMAC implementations
- Exact JOSE algorithm allow-list with optional policy pinning
- Canonical unpadded base64url encoding and strict decoding
- Typed `JwtHeader`, `ClaimsBuilder`, and `TokenBuilder` APIs
- Strict three-segment compact serialization
- Constant-time full-tag signature comparison
- Typed RFC 7519 registered claims
- Expiration, not-before, issued-at, maximum-age, issuer, audience, and subject policy
- Token-size and minimum-secret-length controls
- Exact local `kid` resolution with per-key algorithm pins
- Native sign, verify, and decode CLI
- 249 MoonBit tests plus independent Python and black-box suites
- Cross-target CI and tracked-file engineering evidence

## Install

Add the package to a MoonBit project:

```sh
moon add yyqdbngt/moonbit_jwt
```

Then import it in `moon.pkg`:

```moonbit
import "yyqdbngt/moonbit_jwt"
```

## Issue a token

```moonbit
let secret = @utf8.encode("replace-with-at-least-32-random-bytes")
let token = @moonbit_jwt.TokenBuilder::new(HS256)
  |> @moonbit_jwt.TokenBuilder::key_id("auth-2026-08")
  |> @moonbit_jwt.TokenBuilder::issuer("https://issuer.example")
  |> @moonbit_jwt.TokenBuilder::subject("user-123")
  |> @moonbit_jwt.TokenBuilder::audience("payments-api")
  |> @moonbit_jwt.TokenBuilder::issued_at(1787529600)
  |> @moonbit_jwt.TokenBuilder::expires_at(1787530500)
  |> @moonbit_jwt.TokenBuilder::sign(secret)
```

Use cryptographically random secret bytes from protected configuration.
Do not embed production keys in source code.

## Validate a token

```moonbit
let policy = @moonbit_jwt.ValidationOptions::new(1787529700)
  |> @moonbit_jwt.ValidationOptions::with_algorithm(HS256)
  |> @moonbit_jwt.ValidationOptions::with_issuer("https://issuer.example")
  |> @moonbit_jwt.ValidationOptions::with_audience("payments-api")
  |> @moonbit_jwt.ValidationOptions::require_expiration()
  |> @moonbit_jwt.ValidationOptions::require_issued_at()
  |> @moonbit_jwt.ValidationOptions::with_max_age(900)
  |> @moonbit_jwt.ValidationOptions::with_leeway(30)
  |> @moonbit_jwt.ValidationOptions::with_token_length_limit(8192)
  |> @moonbit_jwt.ValidationOptions::with_minimum_secret_length(32)
match @moonbit_jwt.validate(token, secret, policy) {
  Ok(claims) => // authenticated and policy-checked JSON object
  Err(error) => // reject the credential
}
```

Validation verifies the signature before evaluating claims.
Audience accepts the RFC string and string-array forms.
Registered claims with incorrect JSON types are rejected.

## Rotate named keys

```moonbit
let keys = @moonbit_jwt.KeySet::new()
  |> @moonbit_jwt.KeySet::add(
    @moonbit_jwt.SigningKey::new("auth-2026-08", current_secret)
    |> @moonbit_jwt.SigningKey::with_algorithm(HS256),
  )
  |> @moonbit_jwt.KeySet::add(
    @moonbit_jwt.SigningKey::new("auth-2026-05", retiring_secret)
    |> @moonbit_jwt.SigningKey::with_algorithm(HS256),
  )
match @moonbit_jwt.validate_with_key_set(token, keys, policy) {
  Ok(claims) => // authenticated with the exact protected kid
  Err(_) => // unknown key, mismatch, malformed token, or policy failure
}
```

`kid` is used only as an exact key in the trusted in-memory map.
It is never interpreted as a URL, path, query, or command.
See [Key Rotation](docs/KEY_ROTATION.md).

## Decode without trusting

```moonbit
match @moonbit_jwt.decode(token) {
  Ok(decoded) => {
    let header = decoded.header
    let claims = decoded.claims
    // Both remain untrusted until verify or validate succeeds.
  }
  Err(_) => ()
}
```

Never grant access based on decode-only results.

## Supported algorithms

| Algorithm | Primitive | Tag | Recommended minimum random key |
|---|---|---:|---:|
| HS256 | HMAC-SHA-256 | 32 bytes | 32 bytes |
| HS384 | HMAC-SHA-384 | 48 bytes | 48 bytes |
| HS512 | HMAC-SHA-512 | 64 bytes | 64 bytes |

See [Algorithm Support](docs/ALGORITHM_SUPPORT.md) for design and extension requirements.

## CLI

```sh
moon run --target native cmd/jwt-cli -- sign HS256 '{"sub":"demo"}' 'test-secret'
moon run --target native cmd/jwt-cli -- verify "$TOKEN" 'test-secret'
moon run --target native cmd/jwt-cli -- decode "$TOKEN"
```

Command-line arguments can be visible to local process inspection.
Use the CLI for development and conformance, not as a production secret transport.
See [CLI Reference](docs/CLI.md).

## Error categories

The package returns `JwtError` values for malformed tokens, invalid signatures, algorithms, headers, claims, missing claims, wrong claim types, expiration, not-before, and future issuance.
`JwtError::message` provides concise stable diagnostics.
Network services may intentionally map all authentication failures to one external response.

## Verification

Run the complete local release gate:

```sh
./scripts/release_gate.sh
```

The gate checks formatting, generated interfaces, warnings, build, default and all-target tests, Python unit tests, independent crypto and JWT fixtures, native CLI behavior, and engineering evidence floors.

Focused commands:

```sh
moon test --deny-warn
moon test --target all
python3 -m unittest discover -s tests/python -p 'test_*.py' -v
python3 scripts/jwt_conformance.py validate
python3 scripts/jwt_conformance.py run
bash scripts/jwt_cli_smoke.sh
python3 scripts/project_audit.py --check
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [API Reference](docs/API_REFERENCE.md)
- [Security Model](docs/SECURITY_MODEL.md)
- [Algorithm Support](docs/ALGORITHM_SUPPORT.md)
- [Validation Guide](docs/VALIDATION.md)
- [Key Rotation](docs/KEY_ROTATION.md)
- [CLI Reference](docs/CLI.md)
- [Testing Strategy](docs/TESTING.md)
- [Conformance Fixtures](docs/CONFORMANCE.md)
- [Development Guide](docs/DEVELOPMENT.md)
- [Reviewer Playbook](docs/REVIEWER_PLAYBOOK.md)
- [Release Process](docs/RELEASE.md)
- [Engineering Report](docs/ENGINEERING_REPORT.md)

## Contributing and security

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
Use the private process in [SECURITY.md](SECURITY.md) for suspected vulnerabilities.
Do not place live keys or tokens in issues, tests, or logs.

## License

MIT. See [LICENSE](LICENSE).
