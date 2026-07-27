// SPDX-License-Identifier: Apache-2.0

import Crypto
import Foundation
import XCTest

@testable import RadishPrivacyKit

// swiftlint:disable file_length

private struct LegacyBundleView: Decodable {
    struct Object: Decodable {
        let capID: String
    }

    let objects: [Object]
    let nextSeq: UInt64
}

final class LocalGrainAdapterTests: XCTestCase {

    func testCIDIsDeterministicPerCanonicalBytesAndCapIDIsRandom() throws {
        let adapter = LocalGrainAdapter()
        let bytes = Data("purchase-record-A".utf8)

        let first = try adapter.putPrivateObject(canonicalBytes: bytes)
        let second = try adapter.putPrivateObject(canonicalBytes: bytes)
        XCTAssertEqual(first.payloadCID, second.payloadCID)
        XCTAssertNotEqual(first.capID, second.capID)

        let other = try adapter.putPrivateObject(canonicalBytes: Data("purchase-record-B".utf8))
        XCTAssertNotEqual(other.payloadCID, first.payloadCID)
    }

    func testSealOpenRoundTrip() throws {
        let adapter = LocalGrainAdapter()
        let bytes = Data((0..<512).map { _ in UInt8.random(in: 0...255) })
        let ref = try adapter.putPrivateObject(canonicalBytes: bytes)
        XCTAssertEqual(try adapter.openPrivateObject(capID: ref.capID), bytes)
    }

    func testOpenUnknownThrows() {
        let adapter = LocalGrainAdapter()
        XCTAssertThrowsError(try adapter.openPrivateObject(capID: CapID("cap-deadbeef"))) { error in
            XCTAssertTrue(error is AdapterError)
        }
    }

    func testCorrectVoidsOldEventAtomicallyAndRecordsCorrection() throws {
        let adapter = LocalGrainAdapter()
        let first = try adapter.appendPrivateEvent(type: "PurchaseAppend", body: Data("v1".utf8))
        let corrected = try adapter.putPrivateObject(canonicalBytes: Data("v2".utf8))
        let correction = try adapter.correct(oldEventRef: first, newPayloadCID: corrected.payloadCID)

        let active = adapter.activeEvents()
        XCTAssertFalse(active.contains(first))
        XCTAssertTrue(active.contains(correction))
    }

    func testCorrectUnknownThrows() {
        let adapter = LocalGrainAdapter()
        XCTAssertThrowsError(
            try adapter.correct(
                oldEventRef: EventRef("seq:999"),
                newPayloadCID: PayloadCID("cidv1-sha256-00")
            )
        ) { error in
            XCTAssertTrue(error is AdapterError)
        }
    }

    func testCorrectionLimitFailureDoesNotVoidOriginalEvent() throws {
        let adapter = LocalGrainAdapter(
            bundleLimits: Self.testLimits(maxLedgerEventCount: 1)
        )
        let original = try adapter.appendPrivateEvent(
            type: "PurchaseAppend",
            body: Data("v1".utf8)
        )

        XCTAssertThrowsError(
            try adapter.correct(
                oldEventRef: original,
                newPayloadCID: PayloadCID("cidv1-sha256-00")
            )
        ) { error in
            XCTAssertEqual(error as? SyncBundleError, .bundleResourceLimitExceeded(.ledgerEvents))
        }
        XCTAssertEqual(adapter.activeEvents(), [original])
    }

    func testSyncBundleRoundTripsObjectsIntoReplicaSharingHouseholdSecret() throws {
        let secret = SymmetricKey(size: .bits256)
        let source = LocalGrainAdapter(syncSecret: secret)
        let ref = try source.putPrivateObject(canonicalBytes: Data("shared".utf8))
        _ = try source.appendPrivateEvent(type: "PurchaseAppend", body: Data("e".utf8))
        let bundle = try source.exportSyncBundle()

        let replica = LocalGrainAdapter(syncSecret: secret)
        try replica.importSyncBundle(bundle)
        XCTAssertEqual(try replica.openPrivateObject(capID: ref.capID), Data("shared".utf8))
    }

    func testRepeatedSyncBundleImportDoesNotAmplifyLedger() throws {
        let secret = SymmetricKey(size: .bits256)
        let source = LocalGrainAdapter(syncSecret: secret)
        let ref = try source.putPrivateObject(canonicalBytes: Data("shared".utf8))
        _ = try source.appendPrivateEvent(type: "PurchaseAppend", body: Data("e".utf8))
        let bundle = try source.exportSyncBundle()

        let replica = LocalGrainAdapter(syncSecret: secret)
        try replica.importSyncBundle(bundle)
        let firstEventCount = replica.activeEvents().count
        let firstBundleSize = try replica.exportSyncBundle().count

        try replica.importSyncBundle(bundle)

        XCTAssertEqual(try replica.openPrivateObject(capID: ref.capID), Data("shared".utf8))
        XCTAssertEqual(replica.activeEvents().count, firstEventCount)
        XCTAssertEqual(try replica.exportSyncBundle().count, firstBundleSize)
    }

    func testTamperedCiphertextIsRejectedBeforeImportMutation() throws {
        let secret = SymmetricKey(size: .bits256)
        let source = LocalGrainAdapter(syncSecret: secret)
        _ = try source.putPrivateObject(canonicalBytes: Data("secret-bytes-secret-bytes".utf8))
        let tampered = Self.flipOneCiphertextByte(in: try source.exportSyncBundle())

        let replica = LocalGrainAdapter(syncSecret: secret)
        let healthy = try replica.putPrivateObject(canonicalBytes: Data("healthy".utf8))
        let beforeIDs = Set(replica.storedCapIDs())

        XCTAssertThrowsError(try replica.importSyncBundle(tampered)) { error in
            XCTAssertTrue(error is AdapterError)
        }
        XCTAssertEqual(try replica.openPrivateObject(capID: healthy.capID), Data("healthy".utf8))
        XCTAssertEqual(Set(replica.storedCapIDs()), beforeIDs)
    }

    func testWrongHouseholdSecretIsRejectedBeforeImportMutation() throws {
        let source = LocalGrainAdapter(syncSecretData: Data(repeating: 1, count: 32))
        _ = try source.putPrivateObject(canonicalBytes: Data("private receipt".utf8))

        let replica = LocalGrainAdapter(syncSecretData: Data(repeating: 2, count: 32))
        let healthy = try replica.putPrivateObject(canonicalBytes: Data("healthy".utf8))
        let beforeIDs = Set(replica.storedCapIDs())

        XCTAssertThrowsError(try replica.importSyncBundle(source.exportSyncBundle())) { error in
            XCTAssertTrue(error is AdapterError)
        }
        XCTAssertEqual(try replica.openPrivateObject(capID: healthy.capID), Data("healthy".utf8))
        XCTAssertEqual(Set(replica.storedCapIDs()), beforeIDs)
    }

    func testMalformedObjectDoesNotPartiallyApplyTombstones() throws {
        let secret = SymmetricKey(size: .bits256)
        let replica = LocalGrainAdapter(syncSecret: secret)
        let healthy = try replica.putPrivateObject(canonicalBytes: Data("healthy".utf8))
        let beforeIDs = Set(replica.storedCapIDs())

        let source = LocalGrainAdapter(syncSecret: secret)
        _ = try source.putPrivateObject(canonicalBytes: Data("incoming".utf8))
        let malformed = Self.malformedBundle(
            from: try source.exportSyncBundle(),
            tombstoning: healthy.capID
        )

        XCTAssertThrowsError(try replica.importSyncBundle(malformed)) { error in
            XCTAssertEqual(error as? AdapterError, .bundleAuthenticationFailed)
        }
        XCTAssertEqual(try replica.openPrivateObject(capID: healthy.capID), Data("healthy".utf8))
        XCTAssertEqual(Set(replica.storedCapIDs()), beforeIDs)
    }

    func testRelabeledObjectCannotOverwriteHealthyCapability() throws {
        let secret = SymmetricKey(size: .bits256)
        let replica = LocalGrainAdapter(syncSecret: secret)
        let healthy = try replica.putPrivateObject(canonicalBytes: Data("healthy".utf8))
        let beforeIDs = Set(replica.storedCapIDs())

        let source = LocalGrainAdapter(syncSecret: secret)
        _ = try source.putPrivateObject(canonicalBytes: Data("incoming".utf8))
        let relabeled = Self.relabelFirstObject(
            in: try source.exportSyncBundle(),
            as: healthy.capID
        )

        XCTAssertThrowsError(try replica.importSyncBundle(relabeled)) { error in
            XCTAssertTrue(error is AdapterError)
        }
        XCTAssertEqual(try replica.openPrivateObject(capID: healthy.capID), Data("healthy".utf8))
        XCTAssertEqual(Set(replica.storedCapIDs()), beforeIDs)
    }

    func testDeletedObjectIsNotResurrectedByStaleBundle() throws {
        let secret = SymmetricKey(size: .bits256)
        let deviceA = LocalGrainAdapter(syncSecret: secret)
        let ref = try deviceA.putPrivateObject(canonicalBytes: Data("receipt-X".utf8))
        let staleBundle = try deviceA.exportSyncBundle()  // snapshot taken before the delete

        // Partner (device B) picked up X from that snapshot.
        let deviceB = LocalGrainAdapter(syncSecret: secret)
        try deviceB.importSyncBundle(staleBundle)
        XCTAssertTrue(deviceB.storedCapIDs().contains { $0.value == ref.capID.value })

        // A deletes X, then re-imports B's still-stale bundle (which still has X).
        try deviceA.removePrivateObject(capID: ref.capID)
        try deviceA.importSyncBundle(staleBundle)
        XCTAssertFalse(deviceA.storedCapIDs().contains { $0.value == ref.capID.value })

        // The delete propagates: B imports A's post-delete bundle → drops X too.
        try deviceB.importSyncBundle(try deviceA.exportSyncBundle())
        XCTAssertFalse(deviceB.storedCapIDs().contains { $0.value == ref.capID.value })
    }
}

extension LocalGrainAdapterTests {
    func testAuthenticatedManifestRejectsObjectOmissionBeforeExactReplacement() throws {
        let secretData = Data(repeating: 7, count: 32)
        let source = LocalGrainAdapter(syncSecretData: secretData)
        _ = try source.putPrivateObject(canonicalBytes: Data("incoming".utf8))
        let bundle = try source.exportSyncBundle()
        let tampered = Self.mutatingJSON(bundle) { $0["objects"] = [] }
        XCTAssertNotEqual(tampered, bundle)

        let target = LocalGrainAdapter(syncSecretData: secretData)
        let healthy = try target.putPrivateObject(canonicalBytes: Data("healthy".utf8))

        XCTAssertThrowsError(try target.replaceSyncBundle(tampered)) { error in
            XCTAssertEqual(error as? AdapterError, .bundleAuthenticationFailed)
        }
        XCTAssertEqual(try target.openPrivateObject(capID: healthy.capID), Data("healthy".utf8))
    }

    func testAuthenticatedManifestRejectsInjectedTombstoneBeforeMerge() throws {
        let secretData = Data(repeating: 8, count: 32)
        let source = LocalGrainAdapter(syncSecretData: secretData)
        _ = try source.putPrivateObject(canonicalBytes: Data("incoming".utf8))

        let target = LocalGrainAdapter(syncSecretData: secretData)
        let healthy = try target.putPrivateObject(canonicalBytes: Data("healthy".utf8))
        let tampered = Self.mutatingJSON(try source.exportSyncBundle()) {
            $0["tombstones"] = [healthy.capID.value]
        }

        XCTAssertThrowsError(try target.importSyncBundle(tampered)) { error in
            XCTAssertEqual(error as? AdapterError, .bundleAuthenticationFailed)
        }
        XCTAssertEqual(try target.openPrivateObject(capID: healthy.capID), Data("healthy".utf8))
    }

    func testAuthenticatedManifestRejectsMaximumNextSequenceWithoutCrashing() throws {
        let secretData = Data(repeating: 9, count: 32)
        let source = LocalGrainAdapter(syncSecretData: secretData)
        let bundle = try source.exportSyncBundle()
        let malicious = try Self.resignedJSON(bundle, secretData: secretData) {
            $0["nextSeq"] = NSNumber(value: UInt64.max)
        }

        let target = LocalGrainAdapter(syncSecretData: secretData)
        XCTAssertThrowsError(try target.importSyncBundle(malicious)) { error in
            XCTAssertEqual(error as? AdapterError, .malformedBundle)
        }
    }

    func testLegacyMigrationIgnoresUnauthenticatedSequenceAndDestructiveMetadata() throws {
        let secretData = Data(repeating: 19, count: 32)
        let source = LocalGrainAdapter(syncSecretData: secretData)
        let incoming = try source.putPrivateObject(canonicalBytes: Data("incoming".utf8))
        let poisoned = Self.mutatingJSON(Self.legacyJSON(from: try source.exportSyncBundle())) {
            $0["nextSeq"] = NSNumber(value: UInt64.max - 1)
            $0["ledger"] = [
                [
                    "seq": 0,
                    "type": "InjectedEvent",
                    "bodyB64": ""
                ]
            ]
            $0["voided"] = ["seq:0"]
            $0["tombstones"] = [incoming.capID.value]
        }

        let target = LocalGrainAdapter(syncSecretData: secretData)
        let migrated = try target.migrateLegacySyncBundle(poisoned)

        XCTAssertEqual(try target.openPrivateObject(capID: incoming.capID), Data("incoming".utf8))
        XCTAssertTrue(target.activeEvents().isEmpty)
        XCTAssertEqual(
            try target.appendPrivateEvent(type: "first-trusted-event", body: Data()),
            EventRef("seq:0")
        )

        let replica = LocalGrainAdapter(syncSecretData: secretData)
        try replica.replaceSyncBundle(migrated)
        XCTAssertEqual(try replica.openPrivateObject(capID: incoming.capID), Data("incoming".utf8))
        XCTAssertTrue(replica.activeEvents().isEmpty)
    }

    func testExhaustedSequenceThrowsBeforeMutatingLedger() throws {
        let secretData = Data(repeating: 20, count: 32)
        let source = LocalGrainAdapter(syncSecretData: secretData)
        let exhausted = try Self.resignedJSON(
            source.exportSyncBundle(),
            secretData: secretData
        ) {
            $0["ledger"] = [
                [
                    "seq": NSNumber(value: UInt64.max - 2),
                    "type": "PurchaseAppend",
                    "bodyB64": ""
                ]
            ]
            $0["nextSeq"] = NSNumber(value: UInt64.max - 1)
        }
        try source.replaceSyncBundle(exhausted)
        let eventsBefore = source.activeEvents()

        XCTAssertThrowsError(
            try source.appendPrivateEvent(type: "PurchaseAppend", body: Data())
        ) { error in
            XCTAssertEqual(error as? AdapterError, .sequenceExhausted)
        }
        XCTAssertEqual(source.activeEvents(), eventsBefore)
    }

    func testLegacyMigrationReturnsAuthenticatedBundleWithSameObjects() throws {
        let secretData = Data(repeating: 10, count: 32)
        let source = LocalGrainAdapter(syncSecretData: secretData)
        let ref = try source.putPrivateObject(canonicalBytes: Data("legacy receipt".utf8))
        let legacy = Self.legacyJSON(from: try source.exportSyncBundle())

        let migratedAdapter = LocalGrainAdapter(syncSecretData: secretData)
        let migrated = try migratedAdapter.migrateLegacySyncBundle(legacy)
        XCTAssertEqual(
            try migratedAdapter.openPrivateObject(capID: ref.capID),
            Data("legacy receipt".utf8)
        )

        let replica = LocalGrainAdapter(syncSecretData: secretData)
        try replica.importSyncBundle(migrated)
        XCTAssertEqual(try replica.openPrivateObject(capID: ref.capID), Data("legacy receipt".utf8))
    }

    func testLegacyRollingImportAddsObjectsButIgnoresUnauthenticatedTombstones() throws {
        let secretData = Data(repeating: 11, count: 32)
        let source = LocalGrainAdapter(syncSecretData: secretData)
        let incoming = try source.putPrivateObject(canonicalBytes: Data("incoming".utf8))

        let target = LocalGrainAdapter(syncSecretData: secretData)
        let healthy = try target.putPrivateObject(canonicalBytes: Data("healthy".utf8))
        let legacy = Self.mutatingJSON(Self.legacyJSON(from: try source.exportSyncBundle())) {
            $0["tombstones"] = [healthy.capID.value]
            $0["nextSeq"] = NSNumber(value: UInt64.max - 1)
            $0["voided"] = ["seq:0"]
        }

        try target.importLegacySyncBundle(legacy)

        XCTAssertEqual(try target.openPrivateObject(capID: healthy.capID), Data("healthy".utf8))
        XCTAssertEqual(try target.openPrivateObject(capID: incoming.capID), Data("incoming".utf8))
        _ = try target.appendPrivateEvent(type: "healthy-sequence", body: Data())
    }

    func testFlatAuthenticatedBundleRemainsReadableByLegacyDecoder() throws {
        let source = LocalGrainAdapter()
        _ = try source.putPrivateObject(canonicalBytes: Data("receipt".utf8))

        let decoded = try JSONDecoder().decode(LegacyBundleView.self, from: source.exportSyncBundle())

        XCTAssertEqual(decoded.objects.count, 1)
        XCTAssertEqual(decoded.nextSeq, 0)
    }

    func testTamperedAuthenticatedBundleCannotFallbackToLegacyMigration() throws {
        let secretData = Data(repeating: 15, count: 32)
        let source = LocalGrainAdapter(syncSecretData: secretData)
        _ = try source.putPrivateObject(canonicalBytes: Data("receipt".utf8))
        let tampered = Self.mutatingJSON(try source.exportSyncBundle()) {
            $0["objects"] = []
        }

        let target = LocalGrainAdapter(syncSecretData: secretData)
        XCTAssertThrowsError(try target.migrateLegacySyncBundle(tampered)) { error in
            XCTAssertEqual(error as? AdapterError, .bundleAuthenticationFailed)
        }
    }

    func testPartialV2MarkersNeverQualifyAsLegacy() throws {
        let source = LocalGrainAdapter(syncSecretData: Data(repeating: 16, count: 32))
        let bundle = try source.exportSyncBundle()
        let missingTag = Self.mutatingJSON(bundle) {
            $0.removeValue(forKey: "authenticationTagB64")
        }
        let missingVersion = Self.mutatingJSON(bundle) {
            $0.removeValue(forKey: "version")
        }

        for malformed in [missingTag, missingVersion] {
            XCTAssertThrowsError(try source.migrateLegacySyncBundle(malformed)) { error in
                XCTAssertEqual(error as? AdapterError, .bundleAuthenticationFailed)
            }
        }
    }

    func testFutureAuthenticatedBundleVersionNeverQualifiesAsLegacy() throws {
        let source = LocalGrainAdapter(syncSecretData: Data(repeating: 17, count: 32))
        let future = Self.mutatingJSON(try source.exportSyncBundle()) {
            $0["version"] = 3
        }

        XCTAssertThrowsError(try source.replaceSyncBundle(future)) { error in
            XCTAssertEqual(error as? AdapterError, .bundleAuthenticationFailed)
        }
        XCTAssertThrowsError(try source.migrateLegacySyncBundle(future)) { error in
            XCTAssertEqual(error as? AdapterError, .bundleAuthenticationFailed)
        }
    }

    func testEmptyAuthenticatedBundleHasStableCrossPlatformWireFixture() throws {
        let adapter = LocalGrainAdapter(syncSecretData: Data(repeating: 18, count: 32))
        let expected = [
            "{\"authenticationTagB64\":\"KqlduRYhW6Y2LXkWe+h1OyeL19cOklxltPNNFdoRtzY=\",",
            "\"ledger\":[],\"nextSeq\":0,\"objects\":[],\"tombstones\":[],\"version\":2,\"voided\":[]}"
        ].joined()

        XCTAssertEqual(try adapter.exportSyncBundle(), Data(expected.utf8))
    }

    func testOversizedEncodedBundleIsRejectedBeforeDecodeWithoutMutation() throws {
        let secretData = Data(repeating: 21, count: 32)
        let encodedLimit = 512
        let target = LocalGrainAdapter(
            syncSecretData: secretData,
            bundleLimits: Self.testLimits(maxEncodedBytes: encodedLimit)
        )
        let healthy = try target.putPrivateObject(canonicalBytes: Data("healthy".utf8))
        let oversized = Data(repeating: 0x20, count: encodedLimit + 1)

        XCTAssertThrowsError(try target.importSyncBundle(oversized)) { error in
            XCTAssertEqual(
                error as? SyncBundleError,
                .bundleResourceLimitExceeded(.encodedBytes)
            )
        }
        XCTAssertEqual(try target.openPrivateObject(capID: healthy.capID), Data("healthy".utf8))
    }

    func testDefaultObjectBudgetLeavesEncodedBundleHeadroom() {
        let limits = SyncBundleLimits.default
        let base64ObjectBytes = 4 * ((limits.maxCumulativeObjectBytes + 2) / 3)
        let minimumEnvelopeHeadroom = 8 * 1_024 * 1_024

        XCTAssertLessThanOrEqual(
            base64ObjectBytes + minimumEnvelopeHeadroom,
            limits.maxEncodedBytes
        )
    }

    func testObjectCountLimitRejectsAuthenticatedBundleWithoutMutation() throws {
        let secretData = Data(repeating: 22, count: 32)
        let source = LocalGrainAdapter(syncSecretData: secretData)
        _ = try source.putPrivateObject(canonicalBytes: Data("one".utf8))
        _ = try source.putPrivateObject(canonicalBytes: Data("two".utf8))

        let target = LocalGrainAdapter(
            syncSecretData: secretData,
            bundleLimits: Self.testLimits(maxObjectCount: 1)
        )
        let healthy = try target.putPrivateObject(canonicalBytes: Data("healthy".utf8))

        XCTAssertThrowsError(try target.importSyncBundle(source.exportSyncBundle())) { error in
            XCTAssertEqual(error as? SyncBundleError, .bundleResourceLimitExceeded(.objects))
        }
        XCTAssertEqual(try target.openPrivateObject(capID: healthy.capID), Data("healthy".utf8))
    }

    func testMergedObjectCountCannotExceedLimit() throws {
        let secretData = Data(repeating: 25, count: 32)
        let limits = Self.testLimits(maxObjectCount: 1)
        let source = LocalGrainAdapter(syncSecretData: secretData, bundleLimits: limits)
        _ = try source.putPrivateObject(canonicalBytes: Data("source".utf8))
        let target = LocalGrainAdapter(syncSecretData: secretData, bundleLimits: limits)
        let healthy = try target.putPrivateObject(canonicalBytes: Data("target".utf8))

        XCTAssertThrowsError(try target.importSyncBundle(source.exportSyncBundle())) { error in
            XCTAssertEqual(error as? SyncBundleError, .bundleResourceLimitExceeded(.objects))
        }
        XCTAssertEqual(try target.openPrivateObject(capID: healthy.capID), Data("target".utf8))
    }

    func testMergedEncodedSizeLimitRejectsWithoutMutation() throws {
        let secretData = Data(repeating: 29, count: 32)
        let limits = Self.testLimits(
            maxEncodedBytes: 900,
            maxObjectBytes: 512,
            maxCumulativeObjectBytes: 1_024
        )
        let source = LocalGrainAdapter(syncSecretData: secretData, bundleLimits: limits)
        _ = try source.putPrivateObject(canonicalBytes: Data(repeating: 0x41, count: 260))
        let sourceBundle = try source.exportSyncBundle()

        let target = LocalGrainAdapter(syncSecretData: secretData, bundleLimits: limits)
        let healthy = try target.putPrivateObject(
            canonicalBytes: Data(repeating: 0x42, count: 260)
        )
        let beforeBundle = try target.exportSyncBundle()
        let beforeIDs = Set(target.storedCapIDs())

        XCTAssertThrowsError(try target.importSyncBundle(sourceBundle)) { error in
            XCTAssertEqual(
                error as? SyncBundleError,
                .bundleResourceLimitExceeded(.encodedBytes)
            )
        }
        XCTAssertEqual(Set(target.storedCapIDs()), beforeIDs)
        XCTAssertEqual(try target.exportSyncBundle(), beforeBundle)
        XCTAssertEqual(
            try target.openPrivateObject(capID: healthy.capID),
            Data(repeating: 0x42, count: 260)
        )
    }

    func testLocalObjectWriteCannotMakeStateUnexportable() throws {
        let limits = Self.testLimits(
            maxEncodedBytes: 900,
            maxObjectBytes: 512,
            maxCumulativeObjectBytes: 1_024
        )
        let adapter = LocalGrainAdapter(
            syncSecretData: Data(repeating: 30, count: 32),
            bundleLimits: limits
        )
        _ = try adapter.putPrivateObject(canonicalBytes: Data(repeating: 0x43, count: 260))
        let beforeBundle = try adapter.exportSyncBundle()
        let beforeIDs = Set(adapter.storedCapIDs())

        XCTAssertThrowsError(
            try adapter.putPrivateObject(canonicalBytes: Data(repeating: 0x44, count: 260))
        ) { error in
            XCTAssertEqual(
                error as? SyncBundleError,
                .bundleResourceLimitExceeded(.encodedBytes)
            )
        }
        XCTAssertEqual(Set(adapter.storedCapIDs()), beforeIDs)
        XCTAssertEqual(try adapter.exportSyncBundle(), beforeBundle)
    }

    func testLocalEventAppendCannotMakeStateUnexportable() throws {
        let secretData = Data(repeating: 31, count: 32)
        let firstBody = Data(repeating: 0x45, count: 96)
        let secondBody = Data(repeating: 0x46, count: 96)
        let measuring = LocalGrainAdapter(syncSecretData: secretData)
        _ = try measuring.appendPrivateEvent(type: "PurchaseAppend", body: firstBody)
        let oneEventSize = try measuring.exportSyncBundle().count
        _ = try measuring.appendPrivateEvent(type: "PurchaseAppend", body: secondBody)
        XCTAssertGreaterThan(try measuring.exportSyncBundle().count, oneEventSize)

        let adapter = LocalGrainAdapter(
            syncSecretData: secretData,
            bundleLimits: Self.testLimits(maxEncodedBytes: oneEventSize)
        )
        let first = try adapter.appendPrivateEvent(type: "PurchaseAppend", body: firstBody)
        let beforeBundle = try adapter.exportSyncBundle()

        XCTAssertThrowsError(
            try adapter.appendPrivateEvent(type: "PurchaseAppend", body: secondBody)
        ) { error in
            XCTAssertEqual(
                error as? SyncBundleError,
                .bundleResourceLimitExceeded(.encodedBytes)
            )
        }
        XCTAssertEqual(adapter.activeEvents(), [first])
        XCTAssertEqual(try adapter.exportSyncBundle(), beforeBundle)
    }

    func testCorrectionEncodedSizeFailureDoesNotVoidOriginalEvent() throws {
        let secretData = Data(repeating: 32, count: 32)
        let body = Data(repeating: 0x47, count: 64)
        let payloadCID = PayloadCID("cidv1-sha256-" + String(repeating: "a", count: 64))
        let measuring = LocalGrainAdapter(syncSecretData: secretData)
        let measuredOriginal = try measuring.appendPrivateEvent(type: "PurchaseAppend", body: body)
        let originalSize = try measuring.exportSyncBundle().count
        _ = try measuring.correct(oldEventRef: measuredOriginal, newPayloadCID: payloadCID)
        XCTAssertGreaterThan(try measuring.exportSyncBundle().count, originalSize)

        let adapter = LocalGrainAdapter(
            syncSecretData: secretData,
            bundleLimits: Self.testLimits(maxEncodedBytes: originalSize)
        )
        let original = try adapter.appendPrivateEvent(type: "PurchaseAppend", body: body)
        let beforeBundle = try adapter.exportSyncBundle()

        XCTAssertThrowsError(
            try adapter.correct(oldEventRef: original, newPayloadCID: payloadCID)
        ) { error in
            XCTAssertEqual(
                error as? SyncBundleError,
                .bundleResourceLimitExceeded(.encodedBytes)
            )
        }
        XCTAssertEqual(adapter.activeEvents(), [original])
        XCTAssertEqual(try adapter.exportSyncBundle(), beforeBundle)
    }

    func testCumulativeObjectLimitAppliesToLocalWritesAndMergedState() throws {
        let secretData = Data(repeating: 26, count: 32)
        let limits = Self.testLimits(
            maxObjectBytes: 64,
            maxCumulativeObjectBytes: 90
        )
        let source = LocalGrainAdapter(syncSecretData: secretData, bundleLimits: limits)
        _ = try source.putPrivateObject(canonicalBytes: Data(repeating: 0x43, count: 30))
        let target = LocalGrainAdapter(syncSecretData: secretData, bundleLimits: limits)
        let healthy = try target.putPrivateObject(canonicalBytes: Data(repeating: 0x44, count: 30))

        XCTAssertThrowsError(
            try target.putPrivateObject(canonicalBytes: Data(repeating: 0x45, count: 30))
        ) { error in
            XCTAssertEqual(error as? SyncBundleError, .bundleResourceLimitExceeded(.cumulativeObjectBytes))
        }
        XCTAssertThrowsError(try target.importSyncBundle(source.exportSyncBundle())) { error in
            XCTAssertEqual(error as? SyncBundleError, .bundleResourceLimitExceeded(.cumulativeObjectBytes))
        }
        XCTAssertEqual(
            try target.openPrivateObject(capID: healthy.capID),
            Data(repeating: 0x44, count: 30)
        )
    }

    func testPerObjectLimitRejectsBundleBeforeBase64AllocationAndMutation() throws {
        let secretData = Data(repeating: 23, count: 32)
        let source = LocalGrainAdapter(syncSecretData: secretData)
        _ = try source.putPrivateObject(canonicalBytes: Data(repeating: 0x41, count: 64))

        let target = LocalGrainAdapter(
            syncSecretData: secretData,
            bundleLimits: Self.testLimits(maxObjectBytes: 48)
        )
        let healthy = try target.putPrivateObject(canonicalBytes: Data("healthy".utf8))

        XCTAssertThrowsError(try target.importSyncBundle(source.exportSyncBundle())) { error in
            XCTAssertEqual(error as? SyncBundleError, .bundleResourceLimitExceeded(.objectBytes))
        }
        XCTAssertEqual(try target.openPrivateObject(capID: healthy.capID), Data("healthy".utf8))
    }

    func testConfiguredLimitsPermitBoundarySizedLegitimateBundle() throws {
        let secretData = Data(repeating: 24, count: 32)
        let limits = Self.testLimits(maxObjectCount: 1, maxObjectBytes: 64)
        let source = LocalGrainAdapter(syncSecretData: secretData, bundleLimits: limits)
        let ref = try source.putPrivateObject(canonicalBytes: Data(repeating: 0x42, count: 36))
        let bundle = try source.exportSyncBundle()

        let target = LocalGrainAdapter(syncSecretData: secretData, bundleLimits: limits)
        try target.importSyncBundle(bundle)

        XCTAssertEqual(
            try target.openPrivateObject(capID: ref.capID),
            Data(repeating: 0x42, count: 36)
        )
    }

    /// Flip one byte near the end of the first object's sealed blob (tag/cipher
    /// region, past the 12-byte nonce) so AEAD verification must fail.
    private static func flipOneCiphertextByte(in bundle: Data) -> Data {
        guard var json = try? JSONSerialization.jsonObject(with: bundle) as? [String: Any],
            var objects = json["objects"] as? [[String: Any]],
            !objects.isEmpty,
            let b64 = objects[0]["combinedB64"] as? String,
            var raw = Data(base64Encoded: b64), raw.count > 20
        else {
            return bundle
        }
        raw[raw.count - 5] ^= 0xFF
        objects[0]["combinedB64"] = raw.base64EncodedString()
        json["objects"] = objects
        return (try? JSONSerialization.data(withJSONObject: json)) ?? bundle
    }

    private static func malformedBundle(from bundle: Data, tombstoning capID: CapID) -> Data {
        guard var json = try? JSONSerialization.jsonObject(with: bundle) as? [String: Any],
            var objects = json["objects"] as? [[String: Any]],
            !objects.isEmpty
        else {
            return bundle
        }
        objects[0]["combinedB64"] = "not-valid-base64%%%"
        json["objects"] = objects
        json["tombstones"] = [capID.value]
        return (try? JSONSerialization.data(withJSONObject: json)) ?? bundle
    }

    private static func relabelFirstObject(in bundle: Data, as capID: CapID) -> Data {
        guard var json = try? JSONSerialization.jsonObject(with: bundle) as? [String: Any],
            var objects = json["objects"] as? [[String: Any]],
            !objects.isEmpty
        else {
            return bundle
        }
        objects[0]["capID"] = capID.value
        json["objects"] = objects
        return (try? JSONSerialization.data(withJSONObject: json)) ?? bundle
    }

    private static func mutatingJSON(
        _ data: Data,
        mutation: (inout [String: Any]) -> Void
    ) -> Data {
        guard var json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return data
        }
        mutation(&json)
        return (try? JSONSerialization.data(withJSONObject: json, options: [.sortedKeys])) ?? data
    }

    private static func legacyJSON(from bundle: Data) -> Data {
        mutatingJSON(bundle) {
            $0.removeValue(forKey: "version")
            $0.removeValue(forKey: "authenticationTagB64")
        }
    }

    private static func resignedJSON(
        _ bundle: Data,
        secretData: Data,
        mutation: (inout [String: Any]) -> Void
    ) throws -> Data {
        var json = try XCTUnwrap(
            JSONSerialization.jsonObject(with: bundle) as? [String: Any]
        )
        mutation(&json)
        var payload = json
        payload.removeValue(forKey: "version")
        payload.removeValue(forKey: "authenticationTagB64")
        let payloadData = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: secretData),
            salt: Data("radish/sync-bundle/salt/v2".utf8),
            info: Data("radish/sync-bundle/auth/v2".utf8),
            outputByteCount: 32
        )
        json["authenticationTagB64"] = Data(
            HMAC<SHA256>.authenticationCode(for: payloadData, using: key)
        ).base64EncodedString()
        return try JSONSerialization.data(withJSONObject: json, options: [.sortedKeys])
    }

    private static func testLimits(
        maxEncodedBytes: Int = 16_384,
        maxObjectCount: Int = 10,
        maxLedgerEventCount: Int = 10,
        maxObjectBytes: Int = 1_024,
        maxCumulativeObjectBytes: Int = 8_192
    ) -> SyncBundleLimits {
        SyncBundleLimits(
            maxEncodedBytes: maxEncodedBytes,
            maxObjectCount: maxObjectCount,
            maxLedgerEventCount: maxLedgerEventCount,
            maxMetadataEntryCount: 10,
            maxIdentifierBytes: 256,
            maxObjectBytes: maxObjectBytes,
            maxCumulativeObjectBytes: maxCumulativeObjectBytes,
            maxEventBodyEncodedBytes: 1_024
        )
    }

}

// swiftlint:enable file_length
