// SPDX-License-Identifier: Apache-2.0
// Part of RadishPrivacyKit — the open, auditable boundary of Radish.

import Crypto
import Foundation

/// Content identity for canonical object bytes: a versioned SHA-256.
///
/// `cidv1-sha256-<hex>`. Deterministic for given bytes. The version prefix makes
/// any future identity migration explicit instead of silently changing the
/// identity of existing objects.
public enum RadishCID {
    public static func derive(_ canonicalBytes: Data) -> PayloadCID {
        let digest = SHA256.hash(data: canonicalBytes)
        return PayloadCID("cidv1-sha256-" + digest.map { String(format: "%02x", $0) }.joined())
    }
}
