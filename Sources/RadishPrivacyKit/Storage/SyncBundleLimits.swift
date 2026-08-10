// SPDX-License-Identifier: Apache-2.0
// Part of RadishPrivacyKit — the open, auditable boundary of Radish.

/// Resource limits applied before a sync bundle is authenticated, decoded, or
/// merged. The defaults are deliberately generous for a household history but
/// bounded so an untrusted bundle cannot trigger unbounded allocation or work.
/// Non-positive custom values are normalized to zero so invalid configuration
/// fails through the same recoverable resource-limit errors as untrusted data.
public struct SyncBundleLimits: Equatable, Sendable {
    public let maxEncodedBytes: Int
    public let maxObjectCount: Int
    public let maxLedgerEventCount: Int
    public let maxMetadataEntryCount: Int
    public let maxIdentifierBytes: Int
    public let maxObjectBytes: Int
    public let maxCumulativeObjectBytes: Int
    public let maxEventBodyEncodedBytes: Int

    public static let `default` = SyncBundleLimits(
        maxEncodedBytes: 64 * 1_024 * 1_024,
        maxObjectCount: 50_000,
        maxLedgerEventCount: 100_000,
        maxMetadataEntryCount: 100_000,
        maxIdentifierBytes: 4_096,
        maxObjectBytes: 8 * 1_024 * 1_024,
        // Base64 expands sealed objects by 4/3. Keep object data below the
        // encoded-bundle ceiling so the envelope and ledger retain headroom.
        maxCumulativeObjectBytes: 40 * 1_024 * 1_024,
        maxEventBodyEncodedBytes: 2 * 1_024 * 1_024
    )

    public init(
        maxEncodedBytes: Int,
        maxObjectCount: Int,
        maxLedgerEventCount: Int,
        maxMetadataEntryCount: Int,
        maxIdentifierBytes: Int,
        maxObjectBytes: Int,
        maxCumulativeObjectBytes: Int,
        maxEventBodyEncodedBytes: Int
    ) {
        self.maxEncodedBytes = max(0, maxEncodedBytes)
        self.maxObjectCount = max(0, maxObjectCount)
        self.maxLedgerEventCount = max(0, maxLedgerEventCount)
        self.maxMetadataEntryCount = max(0, maxMetadataEntryCount)
        self.maxIdentifierBytes = max(0, maxIdentifierBytes)
        self.maxObjectBytes = max(0, maxObjectBytes)
        self.maxCumulativeObjectBytes = max(0, maxCumulativeObjectBytes)
        self.maxEventBodyEncodedBytes = max(0, maxEventBodyEncodedBytes)
    }
}

extension SyncBundleLimits {
    static func maximumBase64Length(forDecodedByteCount byteCount: Int) -> Int {
        let (groups, overflow) = byteCount.addingReportingOverflow(2)
        guard !overflow else { return Int.max }
        let (encodedLength, multiplicationOverflow) = (groups / 3)
            .multipliedReportingOverflow(by: 4)
        return multiplicationOverflow ? Int.max : encodedLength
    }
}

/// The bounded resource that caused a bundle operation to be rejected.
public enum SyncBundleResource: String, Equatable, Sendable {
    case encodedBytes
    case objects
    case ledgerEvents
    case metadataEntries
    case identifierBytes
    case objectBytes
    case cumulativeObjectBytes
    case eventBodyBytes
}

/// Failures specific to bounded sync-bundle admission and mutation.
public enum SyncBundleError: Error, Equatable, Sendable {
    case capabilityCollision
    case bundleResourceLimitExceeded(SyncBundleResource)
}
