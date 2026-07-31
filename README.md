# MoonBit JWT

[![CI](https://github.com/123123213weqw/moonbit_jwt/actions/workflows/ci.yml/badge.svg)](https://github.com/123123213weqw/moonbit_jwt/actions/workflows/ci.yml)
![MoonBit](https://img.shields.io/badge/MoonBit-0.1.20260713-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**A pure MoonBit library for [JSON Web Tokens](https://tools.ietf.org/html/rfc7519) (JWT).**

Create and verify JWT tokens with HMAC-SHA256/384/512. Includes from-scratch SHA-256, SHA-384, SHA-512, and HMAC implementations — no FFI, no external dependencies, runs on all MoonBit targets.

## Quick Start

```moonbit
import {
  "123123213weqw/moonbit_jwt" @jwt,
}

fn main {
  // Build claims
  let claims = @jwt.ClaimsBuilder::new()
    |> @jwt.ClaimsBuilder::issuer("my-app")
    |> @jwt.ClaimsBuilder::subject("user123")
    |> @jwt.ClaimsBuilder::expires_at(2000000000)
    |> @jwt.ClaimsBuilder::to_json_string()

  // Sign with HS256
  let token = @jwt.sign_hs256(@jwt.JwtHeader::hs256(), claims, "secret".to_bytes())

  // Validate with full options
  let opts = @jwt.ValidationOptions::new(1000000000)
    |> @jwt.ValidationOptions::with_issuer("my-app")
    |> @jwt.ValidationOptions::with_leeway(30)
  match @jwt.validate(token, "secret".to_bytes(), opts) {
    Ok(_) => println("Valid!")
    Err(_) => println("Invalid!")
  }
}
```

## Modules

| Module | Lines | Description |
|--------|------:|-------------|
| `sha256.mbt` | 170 | SHA-256 (FIPS 180-4), streaming + one-shot |
| `sha512.mbt` | 241 | SHA-512 + SHA-384 (truncated SHA-512) |
| `hmac.mbt` | 30 | HMAC-SHA256 (RFC 2104) |
| `hmac_full.mbt` | 61 | HMAC-SHA384 + HMAC-SHA512 |
| `base64url.mbt` | 128 | Base64 URL-safe encode/decode (RFC 4648) |
| `jwt.mbt` | 143 | JWT types, sign HS256, verify, decode_claims |
| `jwt_full.mbt` | 118 | HS384/HS512 sign + verify_with_alg |
| `claims.mbt` | 187 | ClaimsBuilder for structured claim construction |
| `validator.mbt` | 191 | Full validation (exp/nbf/iss/aud/sub + leeway + algorithm pinning) |
| `decoder.mbt` | 144 | Full token decode with header/claims extraction |
| **Total** | **~1900** | |

## Algorithms

| Algorithm | Hash | Status |
|-----------|------|--------|
| HS256 | HMAC-SHA256 | ✅ |
| HS384 | HMAC-SHA384 | ✅ |
| HS512 | HMAC-SHA512 | ✅ |

## Test Vectors Verified

- `SHA256("") = e3b0c442...` ✅
- `SHA256("abc") = ba7816bf...` ✅
- `SHA512("abc") = ddaf35a1...` ✅
- `SHA384("abc") = cb00753f...` ✅
- `HMAC-SHA256("key", "The quick brown fox...") = f7bc83f4...` ✅
- JWT sign → verify roundtrip (HS256/384/512) ✅
- Token expiration / not-before / issuer / audience validation ✅
- `validate()` accepts HS384/HS512 tokens ✅
- Algorithm pinning rejects mismatches and `alg: none` ✅
- Tampered token rejection ✅

**43 tests, all passing on wasm/wasm-gc/js/native.**

## Development

```bash
moon fmt --check
moon check --deny-warn
moon test --deny-warn
moon test --target all
moon info
```

## License

MIT
