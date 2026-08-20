# API Reference

## Algorithms

`Algorithm` represents `HS256`, `HS384`, and `HS512`.
`Algorithm::parse` accepts exact registered JOSE names.
`Algorithm::to_str` returns the protected header spelling.
Unsupported strings return `None`.

## Headers

`JwtHeader::new` creates a typed protected header.
`JwtHeader::hs256`, `hs384`, and `hs512` provide direct constructors.
`JwtHeader::with_key_id` adds a protected `kid`.
Header serialization includes `typ: JWT` by default.
Protected header validation rejects unsupported extensions.

## Claims

`ClaimsBuilder::new` starts an empty JSON object.
`issuer`, `subject`, `audience`, and `audiences` set identity claims.
`expires_at`, `not_before`, and `issued_at` set NumericDate values.
`jwt_id` sets the token identifier.
`set_string`, `set_int`, `set_bool`, and `set_strings` set common custom shapes.
`set` accepts a raw JSON value.
`remove`, `contains`, and `get` support controlled mutation and inspection.
`to_json` and `to_json_string` materialize the result.

## Token builder

`TokenBuilder::new` binds construction to one supported algorithm.
`key_id` configures the protected identifier.
Claim methods mirror the registered claims builder.
`claim` adds arbitrary JSON.
`header` and `claims_json` inspect the pending token.
`sign` produces compact serialization using supplied secret bytes.

## Signing

`sign_hs256`, `sign_hs384`, and `sign_hs512` are explicit primitive entry points.
`sign_json` signs an existing JSON claims object.
`sign_claims` signs a `ClaimsBuilder`.
Prefer typed entry points over assembling compact segments manually.
Signing does not enforce application claim policy.

## Compact parsing

`TokenSegments::parse` requires exactly three segments.
It requires nonempty header and payload segments.
`signing_input` returns the exact two encoded protected segments.
`signature_bytes` decodes the supplied tag using strict base64url.
The third segment may parse empty so verification can return a precise algorithm or signature failure.

## Decoding

`decode` returns a `DecodedToken` without authenticating it.
`decode_header` returns protected header JSON.
`decode_claims` returns payload JSON.
Typed decoded accessors expose registered claims.
Callers must treat every decode-only result as attacker-controlled.

## Verification

`verify` validates JOSE structure and signature with a supplied secret.
`verify_with_alg` additionally returns the verified algorithm.
Verification binds the HMAC primitive to the protected header.
A successful result authenticates bytes but does not enforce issuer, audience, or time policy.

## Registered claims

`RegisteredClaims::from_json` requires a JSON object.
It validates the types of all registered members.
`has_audience` performs exact membership matching.
`is_expired_at` evaluates expiration for inspection use.
Typed accessors on decoded tokens reuse this strict projection.

## Validation options

`ValidationOptions::new` requires the caller's current NumericDate.
`with_algorithm` pins the supported algorithm.
`with_issuer`, `with_audience`, and `with_subject` constrain identity.
`require_expiration` and `require_issued_at` enforce presence.
`with_max_age` bounds freshness.
`with_leeway` configures nonnegative clock skew tolerance.
`with_token_length_limit` applies an early compact-input limit.
`with_minimum_secret_length` enforces local HMAC key policy.

## Validation

`validate` verifies a supplied secret and then applies claim policy.
`validate_with_expiry` is a compatibility convenience with default policy.
`validate_with_key_set` resolves a trusted named key, verifies, and applies policy.
`is_expired` inspects expiration without signature verification.
Do not use `is_expired` as an authentication decision.

## Keys

`SigningKey::new` associates an exact identifier with secret bytes.
`SigningKey::with_algorithm` pins its intended HMAC algorithm.
`KeySet::new` creates an empty trusted map.
`add` inserts or replaces one identifier.
`remove`, `contains`, and `get` manage local trusted state.
`verify_with_key_set` requires a protected nonempty `kid`.

## Errors

`InvalidToken` covers compact grammar and configured size failures.
`InvalidSignature` covers tag mismatch and secret policy failure.
`InvalidAlgorithm` covers unsupported or mismatched algorithms.
`InvalidHeader` covers protected header structure.
`InvalidClaims` covers semantic policy mismatch.
`InvalidClaimType` covers wrong JSON types.
`MissingClaim` covers required absent members.
`TokenExpired`, `TokenNotYetValid`, and `TokenIssuedInFuture` are temporal categories.
`JwtError::message` produces stable concise diagnostic text.

## Codec and crypto utilities

`base64url_encode` and `base64url_encode_str` emit canonical unpadded output.
`base64url_decode` and `base64url_decode_str` reject noncanonical input.
Hash and HMAC helpers are public for interoperability needs.
Applications should normally use signing and validation APIs rather than composing primitives.

## API selection guide

Use `TokenBuilder` to issue a token.
Use `validate` for a single configured secret.
Use `validate_with_key_set` during named-key rotation.
Use `verify` only when claim policy is handled immediately afterward.
Use `decode` for diagnostics only.
Use explicit hash or HMAC functions only for non-JWT protocol interoperability.
