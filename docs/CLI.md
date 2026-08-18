# CLI Reference

## Purpose

`jwt-cli` is a small native interface for signing, verifying, and decoding tokens.
It is useful for local integration checks and black-box conformance testing.
It shares the library implementation rather than duplicating JWT logic.
It is not a secret manager or a production authentication service.

## Build and invocation

```sh
moon build --target native cmd/jwt-cli
moon run --target native cmd/jwt-cli -- help
```

The exact executable location is toolchain-managed.
Use `moon run` for portable development commands.
The release smoke script demonstrates supported invocations.

## Sign

```sh
moon run --target native cmd/jwt-cli -- \
  sign HS256 '{"sub":"user-123","exp":1900000000}' "$JWT_SECRET"
```

Arguments are algorithm, claims JSON, and secret.
The algorithm must be `HS256`, `HS384`, or `HS512`.
Claims must parse as a JSON object.
The result is written as one compact JWT line.
Avoid literal secrets in interactive shell history.
Prefer a wrapper that reads secrets from protected process configuration.

## Verify

```sh
moon run --target native cmd/jwt-cli -- \
  verify "$TOKEN" "$JWT_SECRET"
```

A successful verification prints authenticated claims JSON.
A failed verification exits nonzero and writes an error to standard error.
Verification validates protected JOSE rules and the signature.
Application-specific issuer and audience policy belongs in library integrations.

## Decode

```sh
moon run --target native cmd/jwt-cli -- decode "$TOKEN"
```

Decode prints protected header and payload information without authenticating it.
Treat all decoded output as attacker-controlled.
Do not use decode output to grant access.
Decode remains useful for diagnostics and fixture inspection.

## Exit behavior

Successful operations exit with status zero.
Usage errors exit nonzero.
Unsupported algorithms exit nonzero.
Malformed compact tokens exit nonzero.
Invalid signatures exit nonzero.
Scripts should test status rather than parse human-readable error wording.

## Input handling

Compact tokens must have exactly three segments.
Base64url input must be canonical and unpadded.
Header and payload must be JSON objects.
Unsupported critical JOSE extensions are rejected.
Secrets are interpreted as UTF-8 command arguments by the CLI.
Library consumers can supply arbitrary byte arrays directly.

## Secure shell use

Do not paste production credentials into shared terminals.
Do not enable shell tracing around commands containing secrets.
Do not store tokens in world-readable temporary files.
Clear temporary environment variables after use.
Remember that process arguments may be visible to local process inspection.
For production tooling, integrate the MoonBit library with a secret-provider API.

## Smoke test

`scripts/jwt_cli_smoke.sh` exercises all supported algorithms.
It signs deterministic claims, verifies the result, and decodes its contents.
It also executes the hostile rejection corpus against the native CLI.
The release gate invokes this test after library and oracle tests.

## Conformance use

The Python oracle can invoke the CLI as a black box.
Positive vectors cover sign, verify, and decode behavior.
Negative vectors require a nonzero exit status.
This separation detects discrepancies between internal unit tests and real command dispatch.
Fixture secrets are test-only and intentionally non-sensitive.

## Automation example

```sh
set -euo pipefail
secret='fixture-secret-not-for-production'
claims='{"iss":"test","sub":"cli","exp":1900000000}'
token=$(moon run --target native cmd/jwt-cli -- sign HS256 "$claims" "$secret")
moon run --target native cmd/jwt-cli -- verify "$token" "$secret" >/dev/null
printf '%s\n' "$token"
```

## Troubleshooting

If the command is missing, confirm the MoonBit toolchain is on `PATH`.
If JSON parsing fails, validate quoting at the shell boundary.
If verification fails, confirm the secret bytes and protected algorithm.
If conformance fails, run the oracle with its validation command first.
If generated interfaces differ, run `moon info` and review the API change.
If behavior differs by target, execute `moon test --target all`.

## Stability

Command names and positional arguments are versioned with the project.
Human-readable diagnostic text may gain context between releases.
Machine integrations should prefer the library API when structured errors are required.
