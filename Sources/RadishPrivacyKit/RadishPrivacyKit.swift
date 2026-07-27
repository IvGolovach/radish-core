// SPDX-License-Identifier: Apache-2.0
// Part of RadishPrivacyKit — the open, auditable boundary of Radish.

import Foundation

/// The open, auditable boundary of Radish.
///
/// Saved and synced household data crosses this module for cryptography,
/// content identity, bundle authentication, and delete propagation. Optional
/// receipt-provider draft creation is a separate, explicitly consented path;
/// its current boundary is documented in the claims matrix and App Privacy
/// answers rather than being hidden behind this package.
///
/// This is the source-available seam behind Radish's trust posture: a reader
/// can see exactly which bytes are allowed to leave a device. It is *not* a
/// reproducible-build guarantee of the App Store binary — see the package
/// `README` for the honest scope of that claim.
///
/// The package is the auditable source of truth for the saved/synced household
/// privacy boundary. Product UI, OCR, extraction, and paywall logic remain in
/// the private application layer.
public enum RadishPrivacyKit {

    /// Semantic version (`MAJOR.MINOR.PATCH`) of the PrivacyKit module.
    ///
    /// Surfaced in diagnostics and the app's about screen so the auditable
    /// layer shipped in a given build is always identifiable.
    public static let version = "0.2.0"
}
