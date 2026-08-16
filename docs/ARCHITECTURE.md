# Architecture

## Purpose

`moonbit_jwt` is a pure MoonBit implementation of compact JSON Web Tokens signed with HMAC.
The design keeps serialization, cryptography, decoding, verification, and policy enforcement separate.
Applications can therefore inspect a token without accidentally treating inspection as authentication.
Every trust decision remains explicit at the API boundary.

## Package map

| Area | Responsibility | Trust boundary |
|---|---|---|
| `base64url.mbt` | canonical unpadded base64url | rejects ambiguous encodings |
| `sha256.mbt` | SHA-224 and SHA-256 compression | deterministic byte transformation |
| `sha512.mbt` | SHA-384 and SHA-512 compression | deterministic byte transformation |
| `hmac.mbt` | HMAC-SHA-256 | key separation and padding |
| `hmac_full.mbt` | HMAC-SHA-384/512 | key separation and padding |
| `jose_header.mbt` | typed protected header | algorithm and extension allow-list |
| `compact.mbt` | three-segment grammar | exact signing-input preservation |
| `decoder.mbt` | JSON decoding and typed access | no signature trust implied |
| `jwt.mbt` | signing and signature verification | constant-time tag comparison |
| `registered_claims.mbt` | RFC claim projection | strict claim types |
| `validator.mbt` | application policy | time and identity decisions |
| `key_set.mbt` | trusted `kid` resolution | local exact-match lookup |
| `token_builder.mbt` | high-level construction | algorithm-safe signing |

## Data flow

1. A builder creates a protected JOSE header and JSON claims object.
2. JSON values are serialized with MoonBit's JSON implementation.
3. Header and payload bytes are encoded with canonical unpadded base64url.
4. The encoded segments are joined by one period to form the signing input.
5. HMAC computes a tag using the algorithm declared by the protected header.
6. The tag is encoded and appended as the third compact segment.
7. Verification parses exactly three segments before reading the header.
8. Protected header validation rejects unknown algorithms and unsupported modes.
9. The signature is recomputed and compared in constant time.
10. Claim policy runs only after successful cryptographic verification.

## Layering rules

The codec layer never invokes validation policy.
The decoder never reports a token as trusted.
The verifier selects only a compiled-in HMAC algorithm.
The validator does not reinterpret malformed claim types.
The key set never performs network, file, or database access.
The CLI delegates all token semantics to the library.
Tests may use internal functions through white-box test files.
Production modules do not depend on test fixtures.

## Public API families

Construction APIs include `ClaimsBuilder`, `JwtHeader`, and `TokenBuilder`.
Inspection APIs include `decode`, `decode_header`, and `decode_claims`.
Authentication APIs include `verify`, typed sign functions, and key-set verification.
Authorization-policy inputs are expressed with `ValidationOptions`.
Structured failures use `JwtError` rather than exceptions or process termination.

## Invariants

A compact token has exactly three segments.
The protected header and payload segments are nonempty.
Base64url input is unpadded and uses only the URL-safe alphabet.
Noncanonical pad bits are rejected rather than normalized.
Only `HS256`, `HS384`, and `HS512` are accepted.
The declared algorithm chooses the matching HMAC primitive.
Signature length and bytes must both match.
Claim containers must be JSON objects.
Registered claim types must match RFC 7519 shapes.
Unsupported critical extensions fail closed.

## Mutation model

Builders expose fluent methods and encapsulate their backing maps.
Key sets use exact string identifiers and replacement semantics.
Validation options are constructed for a single policy evaluation.
Decoded structures preserve the protected data required for inspection.
Secrets remain byte arrays and are never converted to printable strings.

## Extension points

New symmetric algorithms require an enum case, parser entry, signer, verifier, vectors, and documentation.
New registered claims belong in `RegisteredClaims` with strict decoding.
New policy controls belong in `ValidationOptions` and post-verification evaluation.
External key discovery belongs in application code, not the core package.
Detached payloads require a distinct API because the current grammar rejects them.
Asymmetric algorithms should use separate key types to prevent confusion.

## Review checklist

- Does parsing happen before indexing segments?
- Is the protected algorithm validated before cryptographic dispatch?
- Is all signature comparison routed through the constant-time helper?
- Can attacker-controlled data trigger authority lookup?
- Does decoding remain clearly separate from verification?
- Are claim types rejected rather than coerced?
- Are size limits applied before expensive decoding?
- Are new interfaces represented in generated `.mbti` output?
- Are independent vectors added for cryptographic changes?
- Does the release gate cover the affected target?
