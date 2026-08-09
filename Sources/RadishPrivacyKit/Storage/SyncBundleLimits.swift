// SPDX-License-Identifier: Apache-2.0
// Part of RadishPrivacyKit — the open, auditable boundary of Radish.

/// Resource limits applied before a sync bundle is authenticated, decoded, or
/// merged. The defaults are deliberately generous for a household history but
/// bounded so an untrusted bundle cannot trigger unbounded allocation or work.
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
        precondition(maxEncodedBytes > 0)
        precondition(maxObjectCount > 0)
        precondition(maxLedgerEventCount > 0)
        precondition(maxMetadataEntryCount > 0)
        precondition(maxIdentifierBytes > 0)
        precondition(maxObjectBytes > 0)
        precondition(maxCumulativeObjectBytes > 0)
        precondition(maxEventBodyEncodedBytes > 0)

        self.maxEncodedBytes = maxEncodedBytes
        self.maxObjectCount = maxObjectCount
        self.maxLedgerEventCount = maxLedgerEventCount
        self.maxMetadataEntryCount = maxMetadataEntryCount
        self.maxIdentifierBytes = maxIdentifierBytes
        self.maxObjectBytes = maxObjectBytes
        self.maxCumulativeObjectBytes = maxCumulativeObjectBytes
        self.maxEventBodyEncodedBytes = maxEventBodyEncodedBytes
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
