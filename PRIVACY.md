# Privacy Boundary

Radish Core makes one narrow product boundary auditable: how reviewed household
receipt records are identified, sealed, synchronized, corrected, deleted, and
paired between devices.

## Data Covered By This Repository

- Canonical record bytes supplied to `RadishPrivacyKit` after application-level
  review.
- Deterministic content identities derived from those bytes.
- Random capability identifiers and AES-256-GCM sealed objects.
- Authenticated sync-bundle import, export, replacement, and constrained legacy
  migration.
- Append-only correction events, voided-event state, and deletion tombstones.
- Versioned, expiring household QR pairing payloads.

The core receives opaque bytes. It does not know the semantic fields inside a
receipt record and does not contact a network service.

## Data Not Covered By This Repository

- Receipt photographs and camera UI.
- OCR or provider-assisted receipt extraction.
- Draft review UI, grocery categorization, aliasing, or product knowledge.
- Cloud transport configuration and App Store distribution.
- Account, subscription, paywall, or analytics behavior elsewhere in the app.

Radish may process receipt images or text on device or through a disclosed
receipt-processing provider to create an editable draft. Provider behavior is
described in Radish's privacy policy; it is not proven by this repository.

## Secrets And Metadata

The household sync secret is key material and must remain private. Pairing
payloads intentionally carry it so a user can authorize another device through
an explicit QR exchange. Applications integrating this package are responsible
for secure key storage, screen-capture considerations, transport permissions,
and lifecycle management around that exchange.

Content IDs are deterministic. They provide integrity and deduplication, not
confidentiality. Capability IDs are random so storage references do not expose
the content identity directly.

## Honest Open-Source Claim

Reviewing this source can establish how the exported core behaves and whether
its tests cover the documented properties. It cannot establish that a shipped
binary was built from this commit, that every surrounding application path uses
the core correctly, or that a third-party provider has zero retention.
