# Radish Core

[![CI](https://github.com/IvGolovach/radish-core/actions/workflows/ci.yml/badge.svg)](https://github.com/IvGolovach/radish-core/actions/workflows/ci.yml)

Radish Core is the auditable privacy boundary for saved and synchronized
household receipt records in Radish. It is a small Swift package with no UI,
analytics, advertising, OCR, or receipt-processing code.

The repository contains two libraries:

- `RadishPrivacyKit` derives deterministic content identities, seals private
  records, authenticates sync bundles, and preserves correction and deletion
  semantics.
- `RadishPairing` encodes and validates the explicit QR payload used to share a
  household sync secret with another device.

## Security Properties

The implementation and tests demonstrate that:

- saved record bytes are sealed with AES-256-GCM;
- content IDs are derived from canonical plaintext bytes;
- capability IDs are random and are not derived from plaintext;
- sync-bundle manifests are authenticated before state is applied;
- malformed or oversized bundles are rejected before they can mutate healthy
  local state;
- unauthenticated legacy metadata cannot inject tombstones, void ledger events,
  or control sequence state during migration;
- stale bundles cannot resurrect locally deleted records; and
- pairing payloads are versioned, expire, and require a 32-byte household
  secret.

See [PRIVACY.md](PRIVACY.md) for the exact privacy boundary and
[THREAT_MODEL.md](THREAT_MODEL.md) for assumptions and limitations.

## What This Repository Does Not Prove

Radish Core is intentionally not:

- the complete Radish iOS application;
- a reproducible-build proof that an App Store binary matches this source;
- the photo capture, OCR, or receipt extraction pipeline;
- a guarantee about the retention policy of a disclosed processing provider;
- the grocery taxonomy, alias map, product knowledge, subscription, or paywall
  implementation; or
- proof that every part of Radish is free from defects.

The narrow claim is deliberate: this code makes the saved and synchronized
record boundary inspectable without publishing commercially sensitive product
logic.

## Requirements

- Swift 6.0 or newer
- macOS 14 or iOS 18 when integrating the libraries
- Xcode command-line tools for the repository format check

The verification scripts use `/Applications/Xcode.app` by default. Set
`DEVELOPER_DIR` explicitly if Xcode is installed elsewhere.

The libraries use Foundation and Apple's `swift-crypto` package. The core code
is designed to build on Apple platforms and Linux; repository formatting is
checked with the formatter included in Xcode.

## Build And Test

```sh
swift test
swift test -c release
```

Run the complete repository verification on macOS:

```sh
make verify
```

## Package Integration

After the repository is public and versioned, add it as a Swift Package Manager
dependency and select only the library your target needs:

```swift
.package(url: "https://github.com/IvGolovach/radish-core.git", from: "0.2.0")
```

Public APIs are documented in source. The package follows semantic versioning;
see [CHANGELOG.md](CHANGELOG.md) for security and compatibility changes.

## Repository Integrity

Every export records:

- `SOURCE_REVISION`: the exact commit in the private Radish repository;
- `SOURCE_TREE_STATE`: whether that source tree was clean;
- `EXPORT_SCOPE.txt`: every file authorized for export; and
- `EXPORT_MANIFEST.sha256`: a SHA-256 digest for every exported file except the
  manifest itself.

CI rejects unexpected files, modified exported files, symlinks, Cyrillic text,
private module markers, version or dependency-lock drift, formatting
violations, and test failures. This traceability shows where the published core
came from; it still does not establish binary reproducibility for the App Store
application.

## Contributing And Security

Read [CONTRIBUTING.md](CONTRIBUTING.md) before proposing a change. Report a
suspected vulnerability privately according to [SECURITY.md](SECURITY.md).
Never attach real receipt images, household histories, credentials, or sync
secrets to an issue.

## License

Radish Core is licensed under the Apache License 2.0. See [LICENSE](LICENSE) and
[NOTICE](NOTICE).
