// SPDX-License-Identifier: Apache-2.0
// Part of RadishPrivacyKit — the open, auditable boundary of Radish.

import Crypto
import Foundation

/// Content identity for canonical object bytes: a versioned SHA-256.
///
/// `cidv1-sha256-<hex>`. Deterministic for given bytes. Intended to converge
/// with Grain's DAG-CBOR multihash CID only if a future architecture decision
/// exposes compatible object-level primitives. See
/// `docs/radish-grain-decision.md`; the version prefix makes any migration
/// explicit.
public enum RadishCID {
    public static func derive(_ canonicalBytes: Data) -> PayloadCID {
        let digest = SHA256.hash(data: canonicalBytes)
        return PayloadCID("cidv1-sha256-" + digest.map { String(format: "%02x", $0) }.joined())
    }
}
