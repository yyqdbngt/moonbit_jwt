# Key Rotation

## Goal

Rotation replaces signing keys without interrupting verification of unexpired tokens.
The protected `kid` identifies a key within a trusted application-managed set.
The library performs only exact local lookup and never grants the identifier external authority.

## Roles

A signer owns the active key and its identifier.
A verifier owns a set containing the active key and any retiring keys.
Deployment configuration distributes key bytes through a secret manager.
Monitoring observes unknown identifiers and signature failures without recording tokens.
An incident owner controls emergency retirement.

## Normal rotation timeline

1. Generate a new high-entropy key in approved secret storage.
2. Assign a unique opaque identifier such as `auth-2026-08`.
3. Add the new key to every verifier while the old signer remains active.
4. Verify configuration convergence across regions and processes.
5. Switch all signers to the new key and identifier.
6. Retain the old verification key for the maximum token lifetime plus clock skew.
7. Confirm no valid old tokens can remain.
8. Remove the old key from every verifier.
9. Revoke the old secret in secret storage.
10. Record completion and evidence in the deployment log.

## Overlap calculation

The minimum overlap begins when the last old-key token could be issued.
It ends after that token's maximum expiration and permitted leeway.
Queue delays, offline signers, and rollback windows must be included.
Maximum age policy can shorten exposure only when every verifier enforces it.
A deployment rollback must not restore a signer whose key was already removed.

## Key-set construction

```moonbit
let keys = KeySet::new()
  |> KeySet::add(SigningKey::new("auth-2026-08", current)
      |> SigningKey::with_algorithm(HS256))
  |> KeySet::add(SigningKey::new("auth-2026-05", retiring)
      |> SigningKey::with_algorithm(HS256))
```

Use exact identifiers without paths, URLs, or database syntax.
Keep identifiers non-secret and key bytes secret.
Pin each key to its intended algorithm.
Build a fresh trusted set when configuration changes.

## Signing during rotation

`TokenBuilder::key_id` places the identifier in the protected header.
The identifier is covered by the HMAC along with all other header fields.
Signers must never emit an identifier for a different key.
A health check can sign and verify a synthetic short-lived token after configuration reload.
Do not expose the synthetic token in logs.

## Verification during rotation

`verify_with_key_set` first decodes and validates the protected header.
It requires a nonempty `kid`.
It resolves the exact identifier locally.
It checks an optional key algorithm pin.
It verifies the signature using only the resolved key.
It does not try every key after an unknown identifier.
`validate_with_key_set` then applies the normal claim policy.

## Unknown identifiers

Unknown `kid` values must fail closed.
Do not fetch arbitrary URLs derived from them.
Do not interpret them as filenames.
Do not interpolate them into SQL or shell commands.
Do not fall back to the active key.
Rate-limit repeated failures and monitor aggregate counts.

## Emergency compromise

1. Stop affected signers.
2. Generate and deploy a replacement key.
3. Remove the compromised key from verifier sets immediately.
4. Invalidate related sessions or authorization state if needed.
5. Search sanitized telemetry for the compromised identifier.
6. Restore issuance only after verifier convergence.
7. Document the exposure window and affected token classes.
8. Review how the key was stored, accessed, and logged.

Emergency retirement intentionally breaks unexpired tokens signed by the compromised key.
Availability should not override authentication integrity during confirmed compromise.

## Identifier design

Identifiers should be unique within one trust domain.
They may encode a rotation period but should not reveal secret material.
Never reuse an identifier for different key bytes.
Treat replacement under an existing map key as an atomic configuration update.
Prefer short ASCII values that remain easy to audit.

## Operational checks

- Every token has the active `kid` after signer cutover.
- Every verifier trusts both keys during the overlap.
- Key algorithm pins match deployment policy.
- Token lifetime and leeway match the overlap calculation.
- Old-key verification traffic decreases as expected.
- Unknown-key failures do not reveal configured identifiers.
- Secret values do not appear in configuration diffs.
- Rollback instructions account for key retirement state.
- Removal is confirmed across every region.
- The rotation event has an accountable owner.
