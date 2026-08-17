# Validation Guide

## Validation is a policy decision

Cryptographic verification proves that a holder of the shared key signed the encoded bytes.
It does not prove that the token belongs to the current issuer, audience, user, or time window.
`ValidationOptions` combines signature verification with explicit claim requirements.
Use `validate` instead of `decode` at authentication boundaries.

## Minimal secure policy

```moonbit
let options = ValidationOptions::new(now)
  |> ValidationOptions::with_algorithm(HS256)
  |> ValidationOptions::with_issuer("https://issuer.example")
  |> ValidationOptions::with_audience("payments-api")
  |> ValidationOptions::require_expiration()
  |> ValidationOptions::with_minimum_secret_length(32)
match validate(token, secret, options) {
  Ok(claims) => // authenticated claims
  Err(error) => // reject request
}
```

## Option reference

| Builder | Effect |
|---|---|
| `with_algorithm` | require an exact supported `alg` |
| `with_issuer` | require exact `iss` string |
| `with_audience` | require membership in `aud` string or array |
| `with_subject` | require exact `sub` string |
| `require_expiration` | reject a missing `exp` |
| `require_issued_at` | reject a missing `iat` |
| `with_max_age` | require `iat` and bound credential age |
| `with_leeway` | tolerate bounded clock skew |
| `with_token_length_limit` | reject oversized compact input early |
| `with_minimum_secret_length` | enforce local key policy |

## Registered claim types

`iss`, `sub`, and `jti` must be strings when present.
`aud` must be a string or an array containing only strings.
`exp`, `nbf`, and `iat` must be integral JSON numbers representable as `Int`.
Wrong types produce `InvalidClaimType`.
Missing required claims produce `MissingClaim`.
Unknown custom claims remain available in the returned JSON object.

## Expiration

`exp` identifies the last accepted second.
The validator rejects when `now > exp + leeway`.
Require expiration for bearer access tokens.
Choose short lifetimes and rotate refresh credentials separately.
`is_expired` is an inspection helper and does not verify the signature.

## Not before

`nbf` delays validity until a NumericDate.
The validator rejects when `now + leeway < nbf`.
Avoid `nbf` unless delayed activation is a real requirement.
Large future values can create operational confusion during clock incidents.

## Issued at and maximum age

Future `iat` values beyond leeway are rejected.
`require_issued_at` enforces presence without adding an age bound.
`with_max_age` also requires `iat` and rejects old credentials.
Maximum age complements expiration but does not replace it.
Use both when freshness and absolute lifetime are independently important.

## Issuer

Issuer matching is exact and case-sensitive.
Normalize the configured issuer at deployment time, not from token input.
Do not accept suffix, substring, or redirect-based matches.
Use a distinct issuer identifier for each independent signing authority.

## Audience

A token may encode one audience as a string or many as a string array.
The expected audience passes when it is exactly one member.
Empty or mixed-type arrays are rejected by typed claim parsing.
Services should use unique audience identifiers.
Never infer audience from a request Host header without a trusted mapping.

## Subject

Subject matching is exact and case-sensitive.
The application decides whether a subject is a user, service, device, or session.
Do not assume global uniqueness unless the issuer contract promises it.
Combine issuer and subject when constructing a stable principal key.

## Key-set validation

Use `validate_with_key_set` when rotating named trusted keys.
The protected `kid` is required for this path.
Resolution is an exact in-memory map lookup.
The selected key may be pinned to one algorithm.
Unknown key identifiers fail as authentication errors.
Applications must populate the key set from trusted configuration.

## Error mapping

`InvalidToken` means compact syntax or size failure.
`InvalidHeader` means protected JOSE structure failure.
`InvalidAlgorithm` means an unsupported or mismatched algorithm.
`InvalidSignature` means authentication failed.
`InvalidClaims` means a semantic policy mismatch.
`InvalidClaimType` means a registered claim has the wrong JSON shape.
`TokenExpired` and `TokenIssuedInFuture` are temporal categories.
External services may intentionally collapse all categories to HTTP 401.

## Policy review checklist

- Is the expected algorithm pinned?
- Is expiration mandatory?
- Are issuer and audience both constrained?
- Is the clock source reliable?
- Is leeway small and documented?
- Is token age bounded where freshness matters?
- Is the subject interpreted within the issuer namespace?
- Is input size bounded before decoding?
- Is the key long enough and supplied from secret storage?
- Are failures logged without the raw credential?
