// SPDX-License-Identifier: Apache-2.0
// Part of RadishPrivacyKit — the open, auditable boundary of Radish.

import Foundation

/// The inspectable cryptographic package exported from Radish.
///
/// Bytes explicitly supplied to this module cross its cryptography, content
/// identity, bundle authentication, and delete-propagation APIs. The package
/// has no network client, but it cannot observe or constrain storage,
/// networking, analytics, or provider paths elsewhere in an integrating app.
///
/// Reviewing this package is not an independent audit, proof that every app
/// path uses these APIs, or a reproducible-build guarantee for an App Store
/// binary. See the package `README` and `PRIVACY.md` for the precise boundary.
public enum RadishPrivacyKit {

    /// Semantic version (`MAJOR.MINOR.PATCH`) of the PrivacyKit module.
    ///
    /// Available to integrations that want to include the package version in
    /// their own diagnostics or about UI.
    public static let version = "0.2.0"
}
