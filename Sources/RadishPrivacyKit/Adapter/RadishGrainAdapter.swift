// SPDX-License-Identifier: Apache-2.0
// Part of RadishPrivacyKit — the open, auditable boundary of Radish.

import Foundation

/// Content identity of a stored object (versioned SHA-256 over canonical bytes).
public struct PayloadCID: Hashable, Sendable, CustomStringConvertible {
    public let value: String
    public init(_ value: String) { self.value = value }
    public var description: String { value }
}

/// Random capability id for a sealed object (never derived from plaintext/CID).
public struct CapID: Hashable, Sendable, CustomStringConvertible {
    public let value: String
    public init(_ value: String) { self.value = value }
    public var description: String { value }
}

/// Reference to an append-only ledger event.
public struct EventRef: Hashable, Sendable, CustomStringConvertible {
    public let value: String
    public init(_ value: String) { self.value = value }
    public var description: String { value }
}

/// Result of sealing a private object: its content id plus the random capability.
public struct StoredObjectRef: Hashable, Sendable {
    public let payloadCID: PayloadCID
    public let capID: CapID

    public init(payloadCID: PayloadCID, capID: CapID) {
        self.payloadCID = payloadCID
        self.capID = capID
    }
}

/// Outcome of a pairing attempt.
public enum PairingOutcome: Sendable, Equatable {
    /// The local adapter does not itself establish a live household transport.
    case unsupportedSingleDevice
}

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
        maxCumulativeObjectBytes: 48 * 1_024 * 1_024,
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

public enum AdapterError: Error, Equatable, Sendable {
    case objectNotFound(CapID)
    case decryptionFailed
    case unknownEvent(EventRef)
    case malformedBundle
    /// A sealed object decrypted but its bytes don't match the content id it
    /// claims — corruption or a mislabeled object in an imported bundle.
    case integrityCheckFailed(CapID)
    case bundleAuthenticationFailed
    case exactRestoreUnsupported
    case legacyMigrationUnsupported
    case sequenceExhausted
    case capabilityCollision
    case bundleResourceLimitExceeded(SyncBundleResource)
}

/// The thin facade the product codes against. Product code never
/// sees CID/COSE/ledger details — only this contract — so the substrate stays
/// swappable and invisible.
///
/// `LocalGrainAdapter` is the cross-platform reference implementation of this
/// contract and owns the sealed-object and authenticated sync-bundle format.
///
/// `openPrivateObject` is the read companion to `putPrivateObject`; reading
/// sealed objects back is required on-device.
public protocol RadishGrainAdapter: Sendable {
    func putPrivateObject(canonicalBytes: Data) throws -> StoredObjectRef
    func openPrivateObject(capID: CapID) throws -> Data
    func storedCapIDs() -> [CapID]
    /// Permanently remove a sealed object on device (user-initiated delete).
    func removePrivateObject(capID: CapID) throws
    func appendPrivateEvent(type: String, body: Data) throws -> EventRef
    func correct(oldEventRef: EventRef, newPayloadCID: PayloadCID) throws -> EventRef
    func exportSyncBundle() throws -> Data
    /// Atomically replace the adapter state with one fully verified bundle.
    /// Used by product-layer transactions to restore an exact known-good
    /// snapshot; merge import is not a safe rollback because of tombstones.
    func replaceSyncBundle(_ bundle: Data) throws
    /// One-time migration for a pre-authentication local bundle. Implementers
    /// must validate every sealed object before replacing state and return the
    /// same state in the current authenticated wire format.
    func migrateLegacySyncBundle(_ bundle: Data) throws -> Data
    func importSyncBundle(_ bundle: Data) throws
    /// Add-only rolling-upgrade import for bundles written before whole-bundle
    /// authentication. Legacy tombstones must not be honored because their
    /// metadata cannot be authenticated.
    func importLegacySyncBundle(_ bundle: Data) throws
    func pairDevice() throws -> PairingOutcome
}

public extension RadishGrainAdapter {
    func replaceSyncBundle(_: Data) throws {
        throw AdapterError.exactRestoreUnsupported
    }

    func migrateLegacySyncBundle(_: Data) throws -> Data {
        throw AdapterError.legacyMigrationUnsupported
    }

    func importLegacySyncBundle(_: Data) throws {
        throw AdapterError.legacyMigrationUnsupported
    }
}
