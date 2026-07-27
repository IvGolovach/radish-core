// SPDX-License-Identifier: Apache-2.0
// Part of RadishPrivacyKit — the open, auditable boundary of Radish.

import Crypto
import Foundation

/// Pseudonymizes a value, such as a store id, for privacy-safe study bundles.
///
/// HMAC-SHA256 with a per-study salt, truncated. The salt is freshly generated
/// per export and never included in the bundle, so the same store hashes to a
/// different value in every export — aggregates can't be linked across studies.
/// Open and auditable: anyone can confirm what pseudonymization is applied.
public enum SaltedHash {
    public static func of(_ value: String, salt: Data) -> String {
        let mac = HMAC<SHA256>.authenticationCode(for: Data(value.utf8), using: SymmetricKey(data: salt))
        return Data(mac).prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    public static func randomSalt() -> Data {
        SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
    }
}
