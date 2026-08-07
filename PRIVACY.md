# Privacy Boundary

Radish Core makes one narrow implementation boundary inspectable: how opaque
record bytes supplied by an integrating application are identified, sealed,
synchronized, corrected, deleted, and paired between devices.

## Data Covered By This Repository

- Canonical record bytes explicitly supplied to `RadishPrivacyKit`.
- Deterministic content identities derived from those bytes.
- Random capability identifiers and AES-256-GCM sealed objects.
- Authenticated sync-bundle import, export, replacement, and constrained legacy
  migration.
- AES-256-GCM-protected ledger event bodies, random event identities,
  append-only correction events, voided-event state, and deletion tombstones.
- Versioned, expiring household QR pairing payloads.

The package receives opaque bytes. It does not know the semantic fields inside
a receipt record and contains no network client. It cannot observe or constrain
networking, storage, logging, or analytics performed elsewhere by an integrating
application.

## Data Not Covered By This Repository

- Receipt photographs and camera UI.
- OCR or provider-assisted receipt extraction.
- Draft review UI, grocery categorization, aliasing, or product knowledge.
- Cloud transport configuration and App Store distribution.
- Account, subscription, paywall, or analytics behavior elsewhere in the app.

Radish sends receipt photos through a disclosed receipt-processing provider to
create an editable draft only after explicit permission. Provider behavior is
described in the [Radish Privacy Policy](https://www.radish.money/privacy); it is
not proven by this repository.

## Secrets And Metadata

The household sync secret is key material and must remain private. Pairing
payloads intentionally carry it for an explicit device-to-device QR exchange.
Applications integrating this package are responsible for user authorization,
secure key storage, screen-capture considerations, transport permissions, and
lifecycle management around that exchange.

Content IDs are deterministic. They provide integrity and deduplication, not
confidentiality. Capability IDs are random so storage references do not expose
the content identity directly.

Ledger event bodies are encrypted. For rolling v2 compatibility, the outer
`seq`, `type`, `supersedes`, and `payloadCIDLink` fields remain authenticated but
visible. Integrations must treat those fields as metadata and keep confidential
values in the protected body or sealed objects. The protected event-envelope
prefix is reserved and documented by `InMemorySecureSyncStore`.

## What This Source Verifies

Reviewing this source can establish how the published package behaves and
whether its tests cover the documented properties. It is not an independent
audit, and it cannot establish that a shipped binary was built from a tagged
commit, that every surrounding application path uses the package correctly, or
that a third-party provider has zero retention.

Questions about the Radish privacy policy can be sent to
[privacy@radish.money](mailto:privacy@radish.money).
