# Contributing

Thank you for helping improve Radish Core. The repository is intentionally
small so its privacy and security claims remain reviewable.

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
- Application UI, CloudKit configuration, subscriptions, or paywalls.
- Production secrets, real user data, or private operational configuration.
- Changes that weaken validation to support a malformed input.

## Development Workflow

1. Create a focused branch from the current `main` branch.
2. Add or update tests that demonstrate the intended behavior.
3. Keep one logical change per pull request.
4. Run the complete local verification on macOS:

   ```sh
   make verify
   ```

5. Explain security and compatibility effects in the pull request.
6. Update `CHANGELOG.md` when behavior or a public API changes.

CI verifies the approved repository scope, export provenance, file hashes,
formatting, debug tests, and release tests. Pull requests must keep those checks
green without reducing coverage or relaxing security assertions.

## Code Style

Swift source uses the checked-in `.swift-format` configuration. Format a change
with:

```sh
make format
```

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
