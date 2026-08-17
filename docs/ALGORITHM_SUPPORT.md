# Algorithm Support

## Supported matrix

| JOSE `alg` | Hash | HMAC block size | Tag bytes | Status |
|---|---|---:|---:|---|
| `HS256` | SHA-256 | 64 | 32 | supported |
| `HS384` | SHA-384 | 128 | 48 | supported |
| `HS512` | SHA-512 | 128 | 64 | supported |

Names are case-sensitive and parsed exactly.
No implicit aliases or fallback algorithms exist.
The protected header selects the corresponding HMAC implementation.
Validation can pin a narrower expected algorithm.

## Unsupported values

`none` is rejected.
`RS256`, `RS384`, and `RS512` are rejected.
`ES256`, `ES384`, and `ES512` are rejected.
`PS256`, `PS384`, and `PS512` are rejected.
EdDSA is rejected.
Lowercase variants are rejected.
Private algorithm identifiers are rejected.

## Why the allow-list is narrow

A small algorithm surface makes key type and dispatch rules auditable.
All supported algorithms use shared byte-string secrets.
There is no conversion between symmetric and asymmetric key material.
The verifier cannot fall through to an unverified mode.
Each algorithm has independent hash, HMAC, compact-token, and black-box coverage.

## HMAC construction

Keys longer than the hash block size are hashed first.
Short keys are zero-padded to the block size.
The inner digest covers the inner pad followed by the message.
The outer digest covers the outer pad followed by the inner digest.
The full digest is retained as the JWT authentication tag.
Tags are never truncated by the public signing API.

## SHA implementation

SHA-256 uses 512-bit blocks and a 64-bit encoded message length.
SHA-384 and SHA-512 use 1024-bit blocks and a 128-bit length field.
Padding tests cover block-boundary transitions.
Known-answer tests cover empty messages, short messages, and multi-block messages.
Independent Python fixtures guard against self-consistent implementation mistakes.

## Choosing an algorithm

HS256 is broadly interoperable and provides a 256-bit tag.
HS384 provides a 384-bit tag but is less commonly required by protocols.
HS512 provides a 512-bit tag with a larger internal block size.
The practical security level is capped by key entropy and operational handling.
Changing algorithms does not repair a weak or exposed key.
Choose one algorithm per trust domain when interoperability permits.

## Key size policy

For HS256, provision at least 32 random bytes.
For HS384, provision at least 48 random bytes.
For HS512, provision at least 64 random bytes.
These are deployment recommendations rather than automatic defaults.
Use `ValidationOptions::with_minimum_secret_length` to enforce local policy.
The signer accepts byte arrays so callers control their key source.

## Header construction

Use `JwtHeader::hs256`, `JwtHeader::hs384`, or `JwtHeader::hs512`.
Use `JwtHeader::new` when the algorithm is already represented as an enum.
Use typed signing entry points to keep the header and primitive aligned.
`TokenBuilder` is the preferred high-level API.
A `kid` may be added for trusted local key selection.

## Verification sequence

1. Parse exactly three compact segments.
2. Decode canonical protected header bytes.
3. Require a JSON object.
4. Validate JOSE extension rules.
5. Parse the exact supported `alg` name.
6. Apply optional application algorithm pinning.
7. Recompute HMAC over the original encoded signing input.
8. Compare the complete expected and supplied tags in constant time.
9. Decode and validate claims.

## Adding an algorithm

Adding an algorithm is an architectural change, not a one-line parser edit.
Define a distinct key representation if key semantics differ.
Add construction, parsing, signing, verification, and policy branches.
Add published known-answer hash and MAC vectors.
Add deterministic compact JWT vectors from an independent implementation.
Add hostile tests for confusion with every existing key type.
Update the support matrix and security model.
Regenerate public interfaces.
Run all MoonBit targets and the independent oracle.

## Compatibility promise

Existing supported names keep their exact meaning.
Unsupported names continue to fail closed unless a reviewed release adds them.
No release will silently substitute one algorithm for another.
No decoder result should be interpreted as proof that the listed algorithm was verified.
