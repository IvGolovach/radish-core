# Working In Radish Core

This file is the short operating guide for AI coding agents. Radish Core is the
public Swift privacy and household-sync layer behind Radish. The application,
provider integrations, cloud configuration, subscriptions, and production
operations are not in this repository.

## Read Order

Read only what the task needs, in this order:

1. `README.md` for purpose, commands, and repository boundaries.
2. `PRIVACY.md` and `THREAT_MODEL.md` for data and trust boundaries.
3. `CONTRIBUTING.md` for the publication-mirror workflow.
4. The relevant file under `Sources/` and its corresponding tests.
5. `docs/radish-grain-decision.md` only for CID, wire-format, or Grain work.

Code and executable tests are the source of truth for behavior. Security and
privacy documents define the intended boundary. If they disagree, report the
drift; do not guess or silently broaden a claim.

## Source And Test Map

- `Sources/RadishPrivacyKit/Adapter/RadishGrainAdapter.swift` defines the public
  storage and sync contract.
- `Sources/RadishPrivacyKit/Adapter/LocalGrainAdapter.swift` implements sealed
  objects, ledger events, bundle authentication, migration, and merge rules.
- `Sources/RadishPrivacyKit/Adapter/RadishCID.swift` defines content identity.
- `Sources/RadishPrivacyKit/Adapter/SyncBundleLimits.swift` defines admission
  limits for untrusted bundles.
- `Sources/RadishPrivacyKit/RadishPrivacyKit.swift`, its matching test, and
  `VERSION` must remain aligned.
- `Sources/RadishPrivacyKit/SaltedHash.swift` has no direct test; add focused
  coverage if it changes.
- `Tests/RadishPrivacyKitTests/LocalGrainAdapterTests.swift` covers those wire,
  migration, merge, correction, deletion, and tamper cases.
- `Tests/RadishPrivacyKitTests/PublicAPIUsageTests.swift` compiles the public
  integration flow.
- `Sources/RadishPairing/Pairing.swift` and
  `Tests/RadishPairingTests/PairingTests.swift` define and test QR pairing.

## Invariants

Preserve these properties unless the task explicitly changes the public
security contract:

- authenticate and completely stage an incoming current bundle before local
  mutation;
- keep parsing and resource use bounded at untrusted-data boundaries;
- let deletion tombstones win over stale objects;
- treat legacy manifest metadata as untrusted and keep legacy import add-only;
- require exactly 32 bytes of household key material; and
- reject expired, malformed, or unsupported pairing payloads.

Never weaken a fail-closed check or a security assertion merely to make a test
pass. Changes to public APIs, wire formats, migrations, or these invariants need
focused tests and a `CHANGELOG.md` entry.

## Data And Publication Safety

Use synthetic data only. Never add real receipts, household histories,
credentials, tokens, sync secrets, or private application code.
Write documentation, code comments, identifiers, and examples in English.

This repository is a generated publication mirror. Do not hand-edit
`SOURCE_REVISION`, `SOURCE_TREE_STATE`, `EXPORT_SCOPE.txt`, or
`EXPORT_MANIFEST.sha256` to manufacture a passing export. Maintainers regenerate
them from the private integration repository.

## Verification

Start with the smallest relevant test, then run the package suite before
handoff. On macOS, ensure `DEVELOPER_DIR` selects Xcode; the Makefile does this
automatically.

```sh
swift test --disable-sandbox --filter 'RadishPrivacyKitTests.LocalGrainAdapterTests'
swift test --disable-sandbox --filter 'RadishPairingTests.PairingTests'
swift test --disable-sandbox --filter 'RadishPrivacyKitTests.PublicAPIUsageTests'
swift test
```

For security, wire-format, or migration changes, also run:

```sh
swift test -c release
```

On macOS, `make verify` is the complete repository check.

## Completion Report

State what changed, the commands actually run, and their results. Separate
facts proved by code or tests from reasonable inferences and from anything not
verified. Call out security, compatibility, migration, and publication effects
explicitly when they apply.
