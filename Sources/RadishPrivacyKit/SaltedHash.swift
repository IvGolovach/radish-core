// SPDX-License-Identifier: Apache-2.0
// Part of RadishPrivacyKit — the open, auditable boundary of Radish.

import Crypto
import Foundation

/// Pseudonymizes a value, such as a store id, for privacy-safe study bundles.
///
/// HMAC-SHA256 with caller-supplied key material, truncated. Cross-export
/// unlinkability requires the caller to generate a fresh random salt for every
/// export, keep it out of the exported bundle, and avoid reusing it elsewhere.
/// This API cannot enforce that lifecycle by itself.
public enum SaltedHash {
    public static func of(_ value: String, salt: Data) -> String {
        let mac = HMAC<SHA256>.authenticationCode(for: Data(value.utf8), using: SymmetricKey(data: salt))
        return Data(mac).prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    public static func randomSalt() -> Data {
        SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
    }
}
