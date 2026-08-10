# Changelog

Radish Core follows [Semantic Versioning](https://semver.org/).

## Unreleased

The changes below are planned for the first public tag, `0.2.0`.

### Security

- Make publication checks fail closed on manifest coverage and scanner errors,
  scan both the current tree and complete Git history with a checksum-pinned
  Gitleaks release, redact matching content, and retain SwiftPM sandboxing.
- Run pull-request secret scanning from trusted base-branch code, reject
  contributor-controlled suppressions, require Gitleaks 8.30.1 or newer, and
  fail closed on repository enumeration, symlink traversal, or ambiguous source
  revision data.
- Authenticate current sync-bundle manifests before state mutation.
- Restrict legacy migration to individually authenticated sealed objects and
  discard unauthenticated tombstone, ledger, voided-event, and sequence state.
- Require destructive one-time legacy migration to start from a completely
  empty store and atomically commit and return the exact authenticated result.
- Add encoded-size, item-count, identifier, event-body, per-object, and
  cumulative-object resource limits.
- Enforce sync-bundle structural counts and field limits with a streaming JSON
  preflight before Foundation materializes authenticated or legacy bundles.
- Reject sparse near-exhaustion sequence state, enforce generated-identifier
  and decrypted-event-body limits, and make invalid custom limit
  configurations fail recoverably instead of terminating the process.
- Bound pairing-code, decoded JSON, and pairing-metadata sizes before accepting
  an untrusted payload.
- Reject negative, future-issued, reversed, zero-length, or overlong pairing
  validity windows, and prevent default-expiration integer overflow.
- Preserve the original ledger event when a correction cannot be appended.
- Require every active correction payload to resolve to a current
  non-tombstoned object across local mutation, replacement, import, and merge;
  deterministically void losing concurrent siblings while retaining their audit
  events; and restrict `seq:N` aliases to migrated legacy events.
- Require household sync secrets to be exactly 32 bytes.
- Protect ledger event bodies with AES-256-GCM while retaining the authenticated
  outer v2 shape for rolling compatibility.
- Replace sequence-only event identity with random stable event references so
  concurrent devices converge without losing or correcting the wrong event.
- Deterministically migrate authenticated plaintext v2 events and reject event
  or capability identity conflicts before mutation.

### Compatibility

- Rename `RadishGrainAdapter` to `SecureSyncStore`, `LocalGrainAdapter` to
  `InMemorySecureSyncStore`, `AdapterError` to `SecureSyncStoreError`, and
  `LocalGrainAdapterError` to `InMemorySecureSyncStoreError` so the public API
  describes its behavior without implying Grain compatibility.
- Remove the always-unsupported `pairDevice()` storage method and
  `PairingOutcome`; device pairing remains available through `RadishPairing`.
- Require every `SecureSyncStore` conformer to implement exact bundle
  replacement so product-layer rollback cannot silently degrade to an
  unsupported default.
- `InMemorySecureSyncStore(syncSecret:)` and `init(syncSecretData:)` now throw for
  invalid key lengths.
- `EventRef` values are opaque `evt-v1-...` identities instead of `seq:...`.
  Legacy sequence void markers are retained only for migrated v2 events.
- The outer sync bundle remains version 2 so earlier clients can authenticate,
  preserve, merge, and re-export protected event bodies. Earlier clients cannot
  precisely correct a new opaque event reference.
- Sync-bundle preflight rejects unknown fields and duplicate keys. Bundles with
  fields outside the version 2 schema are refused before decoding.

### Repository

- Prepare `RadishPrivacyKit` and `RadishPairing` as one inspectable Swift
  package.
- Add deterministic export scope, source revision, file hashes, privacy
  boundary, threat model, security policy, macOS and Linux CI, and a tested
  public-API example.
- Keep export verification repeatable after SwiftPM creates generated build
  symlinks, while continuing to reject symlinks outside generated state.
- Limit the public package surface to sealed records, authenticated sync, and
  QR pairing by excluding the unrelated study-bundle `SaltedHash` helper.

The `0.2.0` tag will be created only after the final public commit and release
checks are complete. Earlier version numbers were internal development
identifiers, not public releases.
