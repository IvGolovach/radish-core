# Changelog

Radish Core follows [Semantic Versioning](https://semver.org/).

## 0.2.0 - 2026-07-26

### Security

- Authenticate current sync-bundle manifests before state mutation.
- Restrict legacy migration to individually authenticated sealed objects and
  discard unauthenticated tombstone, ledger, voided-event, and sequence state.
- Add encoded-size, item-count, identifier, event-body, per-object, and
  cumulative-object resource limits.
- Preserve the original ledger event when a correction cannot be appended.

### Repository

- Publish `RadishPrivacyKit` and `RadishPairing` as one auditable Swift package.
- Add deterministic export scope, source revision, file hashes, privacy
  boundary, threat model, security policy, and CI verification.

## 0.1.0

- Initial sealed-object, authenticated sync-bundle, deletion, correction, and
  household pairing implementation.
