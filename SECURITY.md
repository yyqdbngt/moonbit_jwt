# Security Policy

## Supported versions

Security fixes are provided for the latest released minor line.
Users should upgrade to the newest patch release before reporting behavior already corrected on main.
Older revisions may receive guidance but are not guaranteed a backport.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting feature for this repository.
If that feature is unavailable, contact the repository owner privately through their verified GitHub profile.
Do not open a public issue for an unpatched vulnerability.
Do not include live secrets, production tokens, or personal data.

Include:

- affected version and commit hash;
- MoonBit version and target;
- minimal reproducer using test-only data;
- expected and observed behavior;
- security impact and realistic attack conditions;
- suggested remediation, if known;
- whether public disclosure has occurred.

## Response targets

The maintainer aims to acknowledge a complete report within three business days.
Triage will establish reproducibility, impact, affected versions, and coordination needs.
Timelines for remediation depend on severity and ecosystem impact.
The reporter will receive status updates at material milestones.

## Coordinated disclosure

Allow maintainers time to develop tests, a fix, release notes, and user guidance.
Coordinate a disclosure date after a patched release is available.
Credit is offered according to the reporter's preference.
Duplicate or already-public findings may be handled on a shorter timeline.

## In-scope examples

Algorithm-confusion or downgrade acceptance.
Signature verification bypass.
Noncanonical encoding that changes authenticated interpretation.
Parser abort or resource exhaustion on untrusted compact tokens.
Incorrect temporal or registered-claim validation.
Key selection that grants attacker-controlled external authority.
Secret-dependent timing behavior in tag comparison.
Cross-target cryptographic disagreement.

## Out-of-scope examples

Token confidentiality, because JWT payloads are not encrypted.
Weak keys selected contrary to documented policy.
Exposure caused by application logging of credentials.
Replay in an application that maintains no replay state.
Claims accepted after an application uses decode without verify or validate.
Unsupported asymmetric algorithms.
Reports requiring access to an already compromised signing key without an additional defect.

## Safe testing

Use only repositories, systems, keys, and tokens you are authorized to test.
Use deterministic fixture secrets that are clearly non-production.
Minimize sensitive data in traces and crash reports.
Prefer a unit test or local CLI reproducer.
Stop testing if it risks availability or user data.

## Security design references

Read `docs/SECURITY_MODEL.md` for guarantees and assumptions.
Read `docs/ALGORITHM_SUPPORT.md` for the exact algorithm surface.
Read `docs/VALIDATION.md` for application policy requirements.
Read `docs/KEY_ROTATION.md` for normal and emergency key replacement.

## Release handling

Confirmed fixes receive regression tests.
Cryptographic fixes receive independent vectors where applicable.
A security release must pass the complete release gate.
Advisories describe affected versions, impact, remediation, and acknowledgements without publishing secrets.
