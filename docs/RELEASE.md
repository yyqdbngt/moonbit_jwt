# Release Process

## Purpose

The release process turns a reviewed main-branch revision into reproducible source evidence.
A release is blocked by any formatting, interface, compilation, test, conformance, CLI, or audit failure.
The same gate is used locally and in GitHub Actions.

## Roles

The release owner coordinates the checklist.
A reviewer confirms security and compatibility decisions.
CI provides independent clean-environment evidence.
The repository owner publishes the tag and release notes.
No single metric automatically authorizes publication.

## Preconditions

The worktree is clean.
The local branch contains the intended reviewed commits.
The remote main branch has not advanced unexpectedly.
The version follows semantic versioning.
The changelog describes all user-visible changes.
Generated public interfaces are current.
No production credential or private fixture is present.

## Version policy

Patch releases fix behavior without intentionally changing the public contract.
Minor releases add backward-compatible API or capability.
Major releases may contain documented breaking changes.
Security corrections may require an expedited patch release.
The version in `moon.mod`, changelog heading, tag, and release title must agree.

## Gate command

```sh
./scripts/release_gate.sh
```

Do not skip phases manually.
Capture the complete output with the release evidence.
Run from the exact revision intended for tagging.
A rerun after any source or documentation change is mandatory.

## Gate phases

1. Record MoonBit, Python, and Git versions.
2. Check MoonBit formatting.
3. Regenerate and compare public interfaces.
4. Run static checks with warnings denied.
5. Build the package.
6. Run default-target tests.
7. Run all-target tests.
8. Compile-check Python tooling.
9. Run Python unit tests.
10. Validate and run independent conformance fixtures.
11. Run the native CLI black-box suite.
12. Enforce engineering evidence floors.

## Evidence generation

```sh
python3 scripts/project_audit.py --format json --files --output engineering-evidence.json
python3 scripts/project_audit.py --format markdown --output engineering-evidence.md
```

JSON supports machine inspection.
Markdown supports release review.
Reports measure tracked files and current Git history only.
Record the commit hash alongside the files.

## History checks

```sh
git rev-list --count HEAD
git log --format='%H %aI %an <%ae>' --reverse
git fsck --full
git status --short --branch
```

Confirm author identity is correct.
Confirm timestamps are ordered and plausible.
Confirm commit subjects describe coherent changes.
Confirm no accidental merge or generated-artifact commit exists.
Never rewrite a published shared branch without explicit owner coordination.

## Publish sequence

1. Fetch the remote main branch.
2. Confirm the remote did not diverge from the reviewed base.
3. Push the reviewed main revision.
4. Create a signed or annotated semantic-version tag.
5. Push the tag.
6. Publish release notes based on the changelog.
7. Attach source evidence if required.
8. Verify the public repository and CI result.
9. Announce compatibility and migration information.

## Source bundle

A Git bundle can preserve the complete branch history.
Create it only after final history and tests are fixed.
Verify the bundle lists the intended main reference.
Store its checksum with release evidence.
A patch series may supplement but does not replace the history bundle.

## Rollback

Do not delete an immutable published tag.
For a bad release, publish a corrected patch release.
If main must be reverted, use explicit revert commits.
For a compromised signing key, follow `KEY_ROTATION.md` immediately.
Document the reason, affected versions, and remediation.

## Security release

Limit pre-disclosure details to the response team.
Prepare fixes, tests, advisory text, and release artifacts together.
Avoid publishing exploit-enabling fixture details before users can update.
Credit reporters according to their preference.
After release, add a regression test that safely preserves the invariant.

## Post-release verification

Install or consume the published revision in a clean environment.
Run a sign, verify, decode, and policy-validation smoke test.
Confirm generated interfaces match the repository.
Confirm docs links resolve.
Confirm CI evidence is retained.
Monitor issue reports and authentication regressions.

## Checklist

- [ ] Clean worktree
- [ ] Correct semantic version
- [ ] Complete changelog
- [ ] Current generated interfaces
- [ ] Release gate passes
- [ ] Evidence reports captured
- [ ] History and author reviewed
- [ ] Remote main fetched and compared
- [ ] Main pushed successfully
- [ ] Tag created and pushed
- [ ] Public CI green
- [ ] Release notes published
