## Summary

Describe the problem and the chosen solution.

## Change type

- [ ] Fix
- [ ] Feature
- [ ] Refactor
- [ ] Test or conformance
- [ ] Documentation
- [ ] CI or release engineering

## Security review

- [ ] Untrusted input paths were reviewed.
- [ ] Decode, verify, and validate boundaries remain explicit.
- [ ] Algorithm and key selection fail closed.
- [ ] No secret, live token, or personal data is included.
- [ ] Claim and time boundaries have tests where relevant.

## Compatibility

Describe public API, token format, error, target, or operational impact.

## Evidence

List focused tests and paste the final result of:

```sh
./scripts/release_gate.sh
```

- [ ] MoonBit formatting passes.
- [ ] Generated interfaces are current.
- [ ] Default and all-target tests pass.
- [ ] Independent conformance passes.
- [ ] Native CLI smoke passes.
- [ ] Engineering audit passes.

## Documentation

List updated guides, examples, interfaces, and changelog entries.

## Reviewer notes

Call out decisions that deserve special attention.
