# Radish Core

[![CI](https://github.com/IvGolovach/radish-core/actions/workflows/ci.yml/badge.svg)](https://github.com/IvGolovach/radish-core/actions/workflows/ci.yml)

Radish Core is an Apache-2.0 Swift package containing the sealed-record,
authenticated-bundle, and QR-pairing primitives exported from Radish. Publishing
this narrow package makes those implementations and their tests inspectable
without publishing the complete application.

The repository contains two libraries:

- `RadishPrivacyKit` derives deterministic content identities, seals private
  records, authenticates sync bundles, and preserves correction and deletion
  semantics.
- `RadishPairing` encodes and validates the explicit QR payload used to share a
  household sync secret with another device.

## Properties Covered By Code And Tests

For bytes explicitly passed through these APIs, the implementation and tests
cover that:

- saved record bytes are sealed with AES-256-GCM;
- content IDs are derived from canonical plaintext bytes;
- capability IDs are random and are not derived from plaintext;
- ledger event identities are random, concurrent same-sequence events converge,
  and event bodies are sealed with AES-256-GCM;
- sync-bundle manifests are authenticated before state is applied;
- malformed or oversized bundles are rejected before they can mutate healthy
  local state;
- unauthenticated legacy metadata cannot inject tombstones, void ledger events,
  or control sequence state during migration;
- authenticated plaintext v2 ledger bodies migrate deterministically without
  exposing their body bytes in the rewritten bundle;
- stale bundles cannot resurrect locally deleted records; and
- pairing payloads are versioned, expire, and require a 32-byte household
  secret.

See [PRIVACY.md](PRIVACY.md) for the package boundary and
[THREAT_MODEL.md](THREAT_MODEL.md) for assumptions and limitations.

## What This Repository Does Not Prove

Radish Core is not:

- the complete Radish iOS application;
- an independent security audit or privacy certification;
- proof that every application data path uses these APIs;
- a reproducible-build proof that an App Store binary matches this source;
- the photo capture, OCR, or receipt extraction pipeline;
- a guarantee about the retention policy of a disclosed processing provider;
- the grocery taxonomy, alias map, product knowledge, subscription, or paywall
  implementation; or
- proof that every part of Radish is free from defects.

The package contains no network client, but it cannot observe or constrain
network traffic in an integrating application. Its narrow claim is that the
published implementation can be inspected and tested on its own terms.

The outer ledger fields `seq`, `type`, `supersedes`, and `payloadCIDLink` remain
authenticated but visible for rolling v2 compatibility. Applications must not
place confidential values in those metadata fields.

## Requirements

- Swift 6.1 or newer
- macOS 14 or iOS 18 when integrating the libraries on Apple platforms
- Xcode command-line tools for the repository format check

CI runs debug and release tests on macOS and Linux. Repository formatting is
checked on macOS with the formatter included in Xcode. The libraries use
Foundation and Apple's `swift-crypto` package.

## Build And Test

```sh
swift test
swift test -c release
```

Run the complete repository verification on macOS:

```sh
make verify
```

The verification scripts use `/Applications/Xcode.app` by default. Set
`DEVELOPER_DIR` explicitly if Xcode is installed elsewhere.

## Package Integration

After the first public `0.2.0` tag is available, declare the package and the
specific product your target needs:

```swift
// swift-tools-version: 6.1
import PackageDescription

let package = Package(
    name: "YourPackage",
    dependencies: [
        .package(
            url: "https://github.com/IvGolovach/radish-core.git",
            from: "0.2.0"
        )
    ],
    targets: [
        .target(
            name: "YourApp",
            dependencies: [
                .product(name: "RadishPrivacyKit", package: "radish-core")
            ]
        )
    ]
)
```

A minimal sealed-object round trip looks like this:

```swift
import Foundation
import RadishPrivacyKit

// Synthetic example only. Production secrets must be generated securely,
// stored as key material, and shared only through an authorized pairing flow.
let secret = Data(repeating: 0xA5, count: 32)
let source = try LocalGrainAdapter(syncSecretData: secret)
let record = Data("synthetic receipt".utf8)
let stored = try source.putPrivateObject(canonicalBytes: record)
let bundle = try source.exportSyncBundle()

let replica = try LocalGrainAdapter(syncSecretData: secret)
try replica.importSyncBundle(bundle)
let replicatedRecord = try replica.openPrivateObject(capID: stored.capID)
precondition(replicatedRecord == record)
```

The same public-API flow is compiled and run by
[`PublicAPIUsageTests`](Tests/RadishPrivacyKitTests/PublicAPIUsageTests.swift).
Public APIs are documented in source. The package follows semantic versioning;
see [CHANGELOG.md](CHANGELOG.md) for security and compatibility changes.

## Export Metadata

Every maintainer export records:

- `SOURCE_REVISION`: the source commit in the non-public Radish integration
  repository;
- `SOURCE_TREE_STATE`: whether that source tree was clean;
- `EXPORT_SCOPE.txt`: every file authorized for export; and
- `EXPORT_MANIFEST.sha256`: a SHA-256 digest for every exported file except the
  manifest itself.

CI checks the fixed file scope, committed manifest, symlinks, known private
module markers, version and dependency-lock consistency, formatting, and tests.
This catches accidental export drift. Because the source repository is not
public and a maintainer can regenerate the metadata, these files are internal
traceability records, not independently verifiable provenance or an App Store
binary attestation. Git history is the authoritative record of the bytes
published in this repository.

## Source And Contributions

This repository is a publication mirror. The non-public integration repository
remains the development source because package changes must also be exercised
against the application. Tagged commits here are authoritative for the bytes in
each public Radish Core release.

Read [CONTRIBUTING.md](CONTRIBUTING.md) before proposing a change. Report a
suspected vulnerability privately according to [SECURITY.md](SECURITY.md).
Never attach real receipt images, household histories, credentials, or sync
secrets to an issue.

## License

Radish Core is licensed under the Apache License 2.0. See [LICENSE](LICENSE) and
[NOTICE](NOTICE).
