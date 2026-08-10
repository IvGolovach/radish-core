# Threat Model

## Purpose

This document describes the security properties and limits of Radish Core. It
is not a threat model for the complete Radish application or its operating
environment.

## Protected Assets

- The 32-byte household sync secret.
- Canonical reviewed record bytes.
- Sealed record objects and their capability identifiers.
- Authenticated sync bundles and sequence state.
- Correction, voided-event, and deletion-tombstone state.
- Pairing payload structure, version, secret length, and validity window.

## Trust Assumptions

- The integrating application supplies canonical record bytes.
- The operating system provides a cryptographically secure random source.
- The integrating application stores the household secret in a platform-secure
  credential store and authorizes transport participants correctly.
- Apple's `swift-crypto` implementation provides the documented AES-GCM, HKDF,
  HMAC, and SHA-256 properties.
- A device that legitimately possesses the household secret is trusted to read
  and create household data.

## Threats In Scope

### Tampering

- Modified ciphertext, nonce, tag, capability ID, or content ID.
- Modified authenticated bundle metadata.
- Modified protected ledger body, event identity, or event metadata.
- Object omission, injected tombstones, voided events, or sequence changes.
- A malformed object attempting to partially apply otherwise valid metadata.

### Rollback And Resurrection

- A stale synchronized bundle attempting to restore a locally deleted record.
- Duplicate imports attempting to amplify ledger entries.
- Concurrent devices independently creating the same sequence number.
- Concurrent devices correcting the same event to different replacement
  objects.
- The same event or capability identity being presented with conflicting
  authenticated content.

### Downgrade And Migration

- A current authenticated bundle being mislabeled as a legacy bundle.
- Unauthenticated legacy metadata attempting to create trusted deletion,
  correction, or sequencing state.
- Repeated or concurrent one-time legacy migration attempting to erase current
  objects, ledger history, sequence state, or deletion tombstones.

Legacy imports are add-only. Individually sealed legacy objects must still
authenticate and match their content IDs. Unauthenticated legacy tombstones,
ledger entries, voided entries, and sequence counters are discarded during an
exact migration.

### Resource Exhaustion

- Oversized encoded bundles.
- Oversized pairing codes, decoded pairing JSON, or pairing metadata.
- Excessive object, ledger, or metadata counts.
- Excessive identifier, event body, individual object, or cumulative object
  sizes.

Limits are enforced before expensive decoding or before state is mutated.

### Pairing Validation

- Malformed or unsupported pairing payloads.
- Secrets with an invalid decoded length.
- Expired pairing payloads.
- Negative, future-issued, reversed, zero-length, or overlong validity windows.

## Security Properties

- AES-256-GCM authenticates each sealed object and binds it to its capability
  and content identity through additional authenticated data.
- HMAC-SHA-256 authenticates the complete current sync-bundle payload before it
  is staged.
- AES-256-GCM protects each ledger event body and binds it to a random event ID
  plus its visible outer metadata.
- Import, replacement, and migration validate data before committing state.
- One-time legacy migration requires a completely empty store and installs the
  validated state while returning its exact authenticated bytes as one
  linearized operation.
- Ledger merge is deterministic by event identity, and conflicting identities
  fail before mutation.
- Every active correction must retain a currently stored non-tombstoned
  replacement across local mutation, replacement, import, and merge. Concurrent
  sibling corrections form a deterministic max-register by event identity;
  losing corrections remain in the audit ledger as voided events.
- Legacy `seq:N` correction aliases resolve only migrated legacy-v2 events,
  never native opaque event identities.
- Tombstones win over stale object copies.
- Pairing payloads are deterministic for stable QR rendering, versioned,
  size-bounded, and time-bounded.

## Threats Outside This Repository

- A compromised device, process, kernel, Apple ID, or iCloud account.
- Malware reading the household secret after the user unlocks a device.
- Screenshot or shoulder-surfing attacks against pairing UI.
- Incorrect CloudKit permissions or application-level authorization.
- Receipt capture, OCR, extraction, provider retention, analytics, or payment
  behavior.
- A malicious or modified application binary that bypasses this package.
- Side-channel resistance beyond the guarantees of the platform and
  `swift-crypto`.
- Availability attacks that remain within the documented resource limits.

## Residual Risks

The core cannot prevent an authorized household device from exporting readable
data after decryption. Legacy add-only migration preserves compatibility, so a
holder of the correct household secret can reintroduce a valid sealed legacy
object unless a current local tombstone already suppresses it. Application
security still depends on correct key storage, participant authorization, and
use of these APIs.

For rolling v2 compatibility, ledger sequence, type, supersedes, and payload-CID
link fields remain visible even though the body is encrypted. Historical
authenticated plaintext event bodies beginning with the reserved
`radish-ledger-v1` marker are not accepted as legacy bodies; known Radish
product bodies were structured JSON and do not use that prefix.
