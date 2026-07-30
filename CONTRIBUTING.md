# Contributing

Thank you for helping improve Radish Core. The repository is intentionally
small so its privacy and security claims remain reviewable.

## Publication Mirror

This repository is generated from a non-public Radish integration repository,
where package changes are tested with the application. Public pull requests are
welcome as proposals, but they are not merged directly into a tagged release.

For an accepted proposal, a maintainer will:

1. port the patch and tests into the integration repository while preserving
   attribution;
2. run package and application-level validation;
3. create a fresh export from a clean source commit; and
4. link the maintainer export pull request back to the original proposal.

Do not edit `SOURCE_REVISION`, `SOURCE_TREE_STATE`, `EXPORT_SCOPE.txt`, or
`EXPORT_MANIFEST.sha256` merely to make a proposal appear export-ready. Those
files are finalized by the maintainer exporter. Tagged commits in this
repository remain authoritative for the bytes in public releases.

## Before You Start

- Read [PRIVACY.md](PRIVACY.md) and [THREAT_MODEL.md](THREAT_MODEL.md).
- Search existing issues before proposing a duplicate change.
- Use synthetic data only. Never submit real receipts, household histories,
  credentials, or sync secrets.
- Report security-sensitive findings through [SECURITY.md](SECURITY.md), not a
  public issue.

## In Scope

- Stronger tests for sealing, authentication, tamper detection, resource
  limits, migration, correction, deletion, or pairing behavior.
- Clearer documentation of the privacy or trust boundary.
- Portability, reliability, and API improvements that preserve documented
  cryptographic semantics.

## Out Of Scope

- Camera, OCR, extraction, or grocery-classification implementation.
- Application UI, cloud transport configuration, subscriptions, or paywalls.
- Production secrets, real user data, or private operational configuration.
- Changes that weaken validation to support malformed input.

## Proposal Workflow

1. Create a focused branch from the current `main` branch.
2. Add or update tests that demonstrate the intended behavior.
3. Keep one logical change per pull request.
4. Run the directly related tests. On macOS, run the complete verification when
   practical:

   ```sh
   make verify
   ```

5. Explain security, compatibility, and migration effects in the pull request.
6. Call out any public API or wire-format change that needs a changelog entry.

CI runs macOS and Linux tests and verifies the approved export scope, committed
manifest, dependency lock, and formatting. A proposal that changes exported
bytes may not pass the manifest check until the linked maintainer export is
created; functional failures still need to be resolved in the proposal.

## Code Style

Swift source uses the checked-in `.swift-format` configuration. Format a change
with:

```sh
make format
```

Documentation and code comments are maintained in English so they can be
reviewed consistently. Unicode is allowed where it is meaningful; CI does not
treat a writing system as a security boundary.

Public declarations should be documented when their purpose or security
contract is not obvious. Prefer explicit errors and fail-closed behavior at
untrusted-data boundaries.

## Licensing

By submitting a contribution, you agree that it may be distributed under the
Apache License 2.0 used by this repository. Add the SPDX header to new Swift
files:

```swift
// SPDX-License-Identifier: Apache-2.0
```
