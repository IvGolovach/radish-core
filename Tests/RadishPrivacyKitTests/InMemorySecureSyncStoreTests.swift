// SPDX-License-Identifier: Apache-2.0

import Crypto
import Foundation
import XCTest

@testable import RadishPrivacyKit

// swiftlint:disable file_length type_body_length

private struct LegacyBundleView: Decodable {
    struct Object: Decodable {
        let capID: String
    }

    let objects: [Object]
    let nextSeq: UInt64
}

private enum LegacyMigrationRaceOutcome: Sendable {
    case success(Data)
    case requiresEmptyStore
    case unexpectedFailure(String)
}

/// Frozen copy of the build-89 v2 manifest behavior at private source revision
/// `e87e57c72eca69b18b4358c2f090b7c4cf64796d`. It deliberately treats event
/// bodies as opaque strings and keys identity by the complete wire event,
/// matching the client that must survive a rolling upgrade.
private struct FrozenV2Client {
    private struct Object: Codable, Hashable {
        let capID: String
        let cidLink: String
        let combinedB64: String
    }

    private struct Event: Codable, Hashable {
        let seq: UInt64
        let type: String
        let bodyB64: String
        let supersedes: String?
        let payloadCIDLink: String?
    }

    private struct Payload: Codable {
        let objects: [Object]
        let ledger: [Event]
        let voided: [String]
        let nextSeq: UInt64
        let tombstones: [String]
    }

    private struct Bundle: Codable {
        let version: Int
        let objects: [Object]
        let ledger: [Event]
        let voided: [String]
        let nextSeq: UInt64
        let tombstones: [String]
        let authenticationTagB64: String

        var payload: Payload {
            Payload(
                objects: objects,
                ledger: ledger,
                voided: voided,
                nextSeq: nextSeq,
                tombstones: tombstones
            )
        }
    }

    private let secretData: Data
    private var objects: [String: Object] = [:]
    private var ledger: [Event] = []
    private var voided: Set<String> = []
    private var nextSeq: UInt64 = 0
    private var tombstones: Set<String> = []

    init(secretData: Data) {
        self.secretData = secretData
    }

    mutating func importBundle(_ data: Data) throws {
        let incoming = try verifiedBundle(data)
        for object in incoming.objects where !tombstones.contains(object.capID) {
            objects[object.capID] = object
        }
        var identities = Set(ledger)
        for event in incoming.ledger where identities.insert(event).inserted {
            ledger.append(event)
        }
        voided.formUnion(incoming.voided)
        tombstones.formUnion(incoming.tombstones)
        for tombstone in tombstones {
            objects.removeValue(forKey: tombstone)
        }
        nextSeq = max(nextSeq, incoming.nextSeq)
    }

    func exportBundle() throws -> Data {
        let payload = Payload(
            objects: objects.values.sorted { $0.capID < $1.capID },
            ledger: ledger,
            voided: voided.sorted(),
            nextSeq: nextSeq,
            tombstones: tombstones.sorted()
        )
        let payloadData = try Self.encoder().encode(payload)
        let bundle = Bundle(
            version: 2,
            objects: payload.objects,
            ledger: payload.ledger,
            voided: payload.voided,
            nextSeq: payload.nextSeq,
            tombstones: payload.tombstones,
            authenticationTagB64: authenticationTag(for: payloadData).base64EncodedString()
        )
        return try Self.encoder().encode(bundle)
    }

    private func verifiedBundle(_ data: Data) throws -> Bundle {
        let bundle = try JSONDecoder().decode(Bundle.self, from: data)
        guard bundle.version == 2,
            let receivedTag = Data(base64Encoded: bundle.authenticationTagB64),
            HMAC<SHA256>.isValidAuthenticationCode(
                receivedTag,
                authenticating: try Self.encoder().encode(bundle.payload),
                using: authenticationKey()
            )
        else {
            throw SecureSyncStoreError.bundleAuthenticationFailed
        }
        return bundle
    }

    private func authenticationTag(for data: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: data, using: authenticationKey()))
    }

    private func authenticationKey() -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: secretData),
            salt: Data("radish/sync-bundle/salt/v2".utf8),
            info: Data("radish/sync-bundle/auth/v2".utf8),
            outputByteCount: 32
        )
    }

    private static func encoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }
}

final class InMemorySecureSyncStoreTests: XCTestCase {

    func testRejectsHouseholdSecretsThatAreNotExactly32Bytes() {
        for byteCount in [0, 1, 31, 33, 64] {
            XCTAssertThrowsError(
                try InMemorySecureSyncStore(syncSecretData: Data(repeating: 0xA5, count: byteCount)),
                "accepted a \(byteCount)-byte household secret"
            )
        }
    }

    func testConcurrentDeviceEventsConvergeAndCorrectionRemainsScoped() throws {
        let secret = SymmetricKey(size: .bits256)
        let deviceA = try InMemorySecureSyncStore(syncSecret: secret)
        let deviceB = try InMemorySecureSyncStore(syncSecret: secret)
        let identicalBody = Data("same receipt marker".utf8)
        let eventA = try deviceA.appendPrivateEvent(type: "PurchaseAppend", body: identicalBody)
        let eventB = try deviceB.appendPrivateEvent(type: "PurchaseAppend", body: identicalBody)

        XCTAssertNotEqual(eventA, eventB)

        try deviceA.importSyncBundle(deviceB.exportSyncBundle())
        try deviceB.importSyncBundle(deviceA.exportSyncBundle())

        XCTAssertEqual(try deviceA.exportSyncBundle(), try deviceB.exportSyncBundle())
        XCTAssertEqual(Set(deviceA.activeEvents()), Set([eventA, eventB]))
        XCTAssertEqual(Set(deviceB.activeEvents()), Set([eventA, eventB]))

        let replacement = try deviceA.putPrivateObject(canonicalBytes: Data("replacement".utf8))
        let correction = try deviceA.correct(oldEventRef: eventA, newPayloadCID: replacement.payloadCID)

        XCTAssertEqual(Set(deviceA.activeEvents()), Set([eventB, correction]))

        try deviceB.importSyncBundle(deviceA.exportSyncBundle())
        try deviceA.importSyncBundle(deviceB.exportSyncBundle())
        XCTAssertEqual(Set(deviceB.activeEvents()), Set([eventB, correction]))
        XCTAssertEqual(try deviceA.exportSyncBundle(), try deviceB.exportSyncBundle())
    }

    func testThreeWayEventMergeIsOrderIndependent() throws {
        let secret = SymmetricKey(size: .bits256)
        let sourceBundles = try ["a", "b", "c"].map { value in
            let source = try InMemorySecureSyncStore(syncSecret: secret)
            _ = try source.appendPrivateEvent(type: "PurchaseAppend", body: Data(value.utf8))
            return try source.exportSyncBundle()
        }
        let importOrders = [
            [0, 1, 2],
            [2, 0, 1],
            [1, 2, 0]
        ]

        let mergedBundles = try importOrders.map { order in
            let target = try InMemorySecureSyncStore(syncSecret: secret)
            for index in order {
                try target.importSyncBundle(sourceBundles[index])
            }
            return try target.exportSyncBundle()
        }

        XCTAssertEqual(Set(mergedBundles).count, 1)
    }

    func testExportedLedgerDoesNotContainPlaintextOrBase64EventBody() throws {
        let secretData = Data(repeating: 0x5A, count: 32)
        let store = try InMemorySecureSyncStore(syncSecretData: secretData)
        let privateBody = Data("2026-07-29|825|1299,499|private-store".utf8)

        _ = try store.appendPrivateEvent(type: "PurchaseAppend", body: privateBody)
        let bundle = try store.exportSyncBundle()
        let encodedBundle = try XCTUnwrap(String(data: bundle, encoding: .utf8))

        XCTAssertFalse(
            encodedBundle.contains(try XCTUnwrap(String(bytes: privateBody, encoding: .utf8)))
        )
        XCTAssertFalse(encodedBundle.contains(privateBody.base64EncodedString()))
    }

    func testAuthenticatedPlaintextV2LedgerMigratesDeterministically() throws {
        let secretData = Data(repeating: 0x61, count: 32)
        let seed = try InMemorySecureSyncStore(syncSecretData: secretData)
        let privateBody = Data("legacy-private-body".utf8)
        let legacyBundle = try Self.resignedJSON(
            seed.exportSyncBundle(),
            secretData: secretData
        ) {
            $0["ledger"] = [
                [
                    "seq": 0,
                    "type": "PurchaseAppend",
                    "bodyB64": privateBody.base64EncodedString()
                ]
            ]
            $0["nextSeq"] = 1
        }

        let deviceA = try InMemorySecureSyncStore(syncSecretData: secretData)
        let deviceB = try InMemorySecureSyncStore(syncSecretData: secretData)
        try deviceA.replaceSyncBundle(legacyBundle)
        try deviceB.replaceSyncBundle(legacyBundle)

        let migratedA = try deviceA.exportSyncBundle()
        let migratedB = try deviceB.exportSyncBundle()
        XCTAssertEqual(migratedA, migratedB)
        XCTAssertEqual(deviceA.activeEvents(), deviceB.activeEvents())
        XCTAssertTrue(try XCTUnwrap(deviceA.activeEvents().first).value.hasPrefix("evt-v1-"))
        XCTAssertFalse(
            try XCTUnwrap(String(data: migratedA, encoding: .utf8))
                .contains(privateBody.base64EncodedString()))
    }

    func testLegacySequenceVoidAppliesToEveryCollidingLegacyEventOnly() throws {
        let secretData = Data(repeating: 0x62, count: 32)
        let seed = try InMemorySecureSyncStore(syncSecretData: secretData)
        let legacyBundle = try Self.resignedJSON(
            seed.exportSyncBundle(),
            secretData: secretData
        ) {
            $0["ledger"] = [
                ["seq": 0, "type": "PurchaseAppend", "bodyB64": Data("a".utf8).base64EncodedString()],
                ["seq": 0, "type": "PurchaseAppend", "bodyB64": Data("b".utf8).base64EncodedString()]
            ]
            $0["voided"] = ["seq:0"]
            $0["nextSeq"] = 1
        }

        let migrated = try InMemorySecureSyncStore(syncSecretData: secretData)
        try migrated.replaceSyncBundle(legacyBundle)
        XCTAssertTrue(migrated.activeEvents().isEmpty)

        let native = try migrated.appendPrivateEvent(type: "PurchaseAppend", body: Data("c".utf8))
        XCTAssertEqual(migrated.activeEvents(), [native])
    }

    func testLegacySequenceVoidRemainsConvergentWhenCollidingEventArrivesLater() throws {
        let secretData = Data(repeating: 0x6A, count: 32)
        let seed = try InMemorySecureSyncStore(syncSecretData: secretData)
        let emptyBundle = try seed.exportSyncBundle()
        let eventA: [String: Any] = [
            "seq": 0,
            "type": "PurchaseAppend",
            "bodyB64": Data("a".utf8).base64EncodedString()
        ]
        let eventB: [String: Any] = [
            "seq": 0,
            "type": "PurchaseAppend",
            "bodyB64": Data("b".utf8).base64EncodedString()
        ]
        let bundleA = try Self.resignedJSON(emptyBundle, secretData: secretData) {
            $0["ledger"] = [eventA]
            $0["voided"] = ["seq:0"]
            $0["nextSeq"] = 1
        }
        let bundleB = try Self.resignedJSON(emptyBundle, secretData: secretData) {
            $0["ledger"] = [eventB]
            $0["nextSeq"] = 1
        }
        let combinedBundle = try Self.resignedJSON(emptyBundle, secretData: secretData) {
            $0["ledger"] = [eventA, eventB]
            $0["voided"] = ["seq:0"]
            $0["nextSeq"] = 1
        }

        let lateMerge = try InMemorySecureSyncStore(syncSecretData: secretData)
        try lateMerge.replaceSyncBundle(bundleA)
        try lateMerge.importSyncBundle(bundleB)

        let earlyMerge = try InMemorySecureSyncStore(syncSecretData: secretData)
        try earlyMerge.replaceSyncBundle(combinedBundle)

        XCTAssertTrue(lateMerge.activeEvents().isEmpty)
        XCTAssertTrue(earlyMerge.activeEvents().isEmpty)
        XCTAssertEqual(try lateMerge.exportSyncBundle(), try earlyMerge.exportSyncBundle())
    }

    func testProtectedLedgerTamperingFailsBeforeMutationEvenWithValidOuterHMAC() throws {
        let secretData = Data(repeating: 0x63, count: 32)
        let source = try InMemorySecureSyncStore(syncSecretData: secretData)
        _ = try source.appendPrivateEvent(type: "PurchaseAppend", body: Data("private".utf8))
        let tampered = try Self.resignedJSON(
            source.exportSyncBundle(),
            secretData: secretData
        ) { json in
            guard var ledger = json["ledger"] as? [[String: Any]],
                var encoded = ledger.first?["bodyB64"] as? String,
                var body = Data(base64Encoded: encoded), !body.isEmpty
            else { return }
            body[body.index(before: body.endIndex)] ^= 0xFF
            encoded = body.base64EncodedString()
            ledger[0]["bodyB64"] = encoded
            json["ledger"] = ledger
        }

        let target = try InMemorySecureSyncStore(syncSecretData: secretData)
        let healthy = try target.appendPrivateEvent(type: "Healthy", body: Data())
        let before = try target.exportSyncBundle()
        XCTAssertThrowsError(try target.importSyncBundle(tampered)) { error in
            XCTAssertTrue(error is InMemorySecureSyncStoreError)
        }
        XCTAssertEqual(target.activeEvents(), [healthy])
        XCTAssertEqual(try target.exportSyncBundle(), before)
    }

    func testProtectedLedgerMetadataTamperingFailsBeforeMutation() throws {
        let secretData = Data(repeating: 0x6B, count: 32)
        let source = try InMemorySecureSyncStore(syncSecretData: secretData)
        _ = try source.appendPrivateEvent(type: "PurchaseAppend", body: Data("private".utf8))
        let bundle = try source.exportSyncBundle()

        let changedSequence = try Self.resignedJSON(bundle, secretData: secretData) { json in
            guard var ledger = json["ledger"] as? [[String: Any]] else { return }
            ledger[0]["seq"] = 1
            json["ledger"] = ledger
            json["nextSeq"] = 2
        }
        let changedType = try Self.resignedJSON(bundle, secretData: secretData) { json in
            guard var ledger = json["ledger"] as? [[String: Any]] else { return }
            ledger[0]["type"] = "Other"
            json["ledger"] = ledger
        }
        let changedSupersedes = try Self.resignedJSON(bundle, secretData: secretData) { json in
            guard var ledger = json["ledger"] as? [[String: Any]] else { return }
            ledger[0]["supersedes"] = "evt-v1-" + String(repeating: "0", count: 64)
            json["ledger"] = ledger
        }
        let changedPayloadLink = try Self.resignedJSON(bundle, secretData: secretData) { json in
            guard var ledger = json["ledger"] as? [[String: Any]] else { return }
            ledger[0]["payloadCIDLink"] = "cidv1-sha256-" + String(repeating: "0", count: 64)
            json["ledger"] = ledger
        }

        for tampered in [changedSequence, changedType, changedSupersedes, changedPayloadLink] {
            let target = try InMemorySecureSyncStore(syncSecretData: secretData)
            let healthy = try target.appendPrivateEvent(type: "Healthy", body: Data())
            let before = try target.exportSyncBundle()

            XCTAssertThrowsError(try target.importSyncBundle(tampered)) { error in
                XCTAssertTrue(error is InMemorySecureSyncStoreError)
            }
            XCTAssertEqual(target.activeEvents(), [healthy])
            XCTAssertEqual(try target.exportSyncBundle(), before)
        }
    }

    func testValidConflictingEventIdentityIsRejectedAtomically() throws {
        let secretData = Data(repeating: 0x6C, count: 32)
        let source = try InMemorySecureSyncStore(syncSecretData: secretData)
        _ = try source.appendPrivateEvent(type: "PurchaseAppend", body: Data("original".utf8))
        let original = try source.exportSyncBundle()
        let eventID = try Self.firstProtectedEventID(in: original)
        let conflictingBody = try Self.protectedEventBody(
            secretData: secretData,
            eventID: eventID,
            seq: 0,
            type: "Conflicting",
            body: Data("different".utf8)
        )
        let conflicting = try Self.resignedJSON(original, secretData: secretData) { json in
            guard var ledger = json["ledger"] as? [[String: Any]] else { return }
            ledger[0]["type"] = "Conflicting"
            ledger[0]["bodyB64"] = conflictingBody
            json["ledger"] = ledger
        }

        let target = try InMemorySecureSyncStore(syncSecretData: secretData)
        try target.replaceSyncBundle(original)
        let before = try target.exportSyncBundle()

        XCTAssertThrowsError(try target.importSyncBundle(conflicting)) { error in
            XCTAssertEqual(
                error as? InMemorySecureSyncStoreError,
                .eventIdentityCollision(EventRef("evt-v1-" + eventID))
            )
        }
        XCTAssertEqual(try target.exportSyncBundle(), before)
    }

    func testLegacyObjectCapabilityCollisionIsRejectedAtomically() throws {
        let secretData = Data(repeating: 0x6D, count: 32)
        let target = try InMemorySecureSyncStore(syncSecretData: secretData)
        let healthy = try target.putPrivateObject(canonicalBytes: Data("healthy".utf8))
        let before = try target.exportSyncBundle()
        let incomingBytes = Data("different".utf8)
        let incomingCID = RadishCID.derive(incomingBytes)
        let incomingCombined = try Self.sealedObjectBody(
            secretData: secretData,
            capID: healthy.capID,
            cid: incomingCID,
            body: incomingBytes
        )
        let legacyConflict = Self.mutatingJSON(Self.legacyJSON(from: before)) { json in
            json["objects"] = [
                [
                    "capID": healthy.capID.value,
                    "cidLink": incomingCID.value,
                    "combinedB64": incomingCombined.base64EncodedString()
                ]
            ]
        }

        XCTAssertThrowsError(try target.importLegacySyncBundle(legacyConflict)) { error in
            XCTAssertEqual(error as? SyncBundleError, .capabilityCollision)
        }
        XCTAssertEqual(try target.exportSyncBundle(), before)
        XCTAssertEqual(try target.openPrivateObject(capID: healthy.capID), Data("healthy".utf8))
    }

    func testFrozenOldV2ClientAuthenticatesMergesAndReexportsProtectedLedger() throws {
        let secretData = Data(repeating: 0x64, count: 32)
        let sourceA = try InMemorySecureSyncStore(syncSecretData: secretData)
        let sourceB = try InMemorySecureSyncStore(syncSecretData: secretData)
        let eventA = try sourceA.appendPrivateEvent(type: "PurchaseAppend", body: Data("a".utf8))
        let eventB = try sourceB.appendPrivateEvent(type: "PurchaseAppend", body: Data("b".utf8))

        var oldClient = FrozenV2Client(secretData: secretData)
        try oldClient.importBundle(sourceA.exportSyncBundle())
        try oldClient.importBundle(sourceB.exportSyncBundle())
        let oldClientReexport = try oldClient.exportBundle()

        let candidate = try InMemorySecureSyncStore(syncSecretData: secretData)
        try candidate.replaceSyncBundle(oldClientReexport)
        XCTAssertEqual(Set(candidate.activeEvents()), Set([eventA, eventB]))

        let candidateOnlyMerge = try InMemorySecureSyncStore(syncSecretData: secretData)
        try candidateOnlyMerge.importSyncBundle(sourceB.exportSyncBundle())
        try candidateOnlyMerge.importSyncBundle(sourceA.exportSyncBundle())
        XCTAssertEqual(
            try candidate.exportSyncBundle(),
            try candidateOnlyMerge.exportSyncBundle()
        )
    }

    func testOldPlaintextEventAppendedBesideProtectedEventIsMigrated() throws {
        let secretData = Data(repeating: 0x65, count: 32)
        let source = try InMemorySecureSyncStore(syncSecretData: secretData)
        let native = try source.appendPrivateEvent(type: "PurchaseAppend", body: Data("new".utf8))
        let oldBody = Data("old".utf8)
        let hybrid = try Self.resignedJSON(
            source.exportSyncBundle(),
            secretData: secretData
        ) { json in
            var ledger = json["ledger"] as? [[String: Any]] ?? []
            ledger.append([
                "seq": 1,
                "type": "PurchaseAppend",
                "bodyB64": oldBody.base64EncodedString()
            ])
            json["ledger"] = ledger
            json["nextSeq"] = 2
        }

        let candidate = try InMemorySecureSyncStore(syncSecretData: secretData)
        try candidate.replaceSyncBundle(hybrid)
        XCTAssertEqual(candidate.activeEvents().count, 2)
        XCTAssertTrue(candidate.activeEvents().contains(native))
        XCTAssertFalse(
            try XCTUnwrap(String(data: candidate.exportSyncBundle(), encoding: .utf8))
                .contains(oldBody.base64EncodedString()))
    }

    func testBoundarySizedLegacyEventBodyRemainsMigratable() throws {
        let secretData = Data(repeating: 0x66, count: 32)
        let limits = Self.testLimits()
        let seed = try InMemorySecureSyncStore(syncSecretData: secretData, bundleLimits: limits)
        let boundaryBody = Data(repeating: 0x41, count: 768)
        XCTAssertEqual(boundaryBody.base64EncodedString().utf8.count, 1_024)
        let legacyBundle = try Self.resignedJSON(
            seed.exportSyncBundle(),
            secretData: secretData
        ) {
            $0["ledger"] = [
                [
                    "seq": 0,
                    "type": "Boundary",
                    "bodyB64": boundaryBody.base64EncodedString()
                ]
            ]
            $0["nextSeq"] = 1
        }

        let target = try InMemorySecureSyncStore(syncSecretData: secretData, bundleLimits: limits)
        try target.replaceSyncBundle(legacyBundle)
        XCTAssertEqual(target.activeEvents().count, 1)
        _ = try target.exportSyncBundle()
    }

    func testReservedProtectedEnvelopePrefixIsNotAcceptedAsLegacyPlaintext() throws {
        let secretData = Data(repeating: 0x6E, count: 32)
        let seed = try InMemorySecureSyncStore(syncSecretData: secretData)
        let reservedBody = Data("radish-ledger-v1historical-plaintext".utf8)
        let bundle = try Self.resignedJSON(
            seed.exportSyncBundle(),
            secretData: secretData
        ) {
            $0["ledger"] = [
                [
                    "seq": 0,
                    "type": "Legacy",
                    "bodyB64": reservedBody.base64EncodedString()
                ]
            ]
            $0["nextSeq"] = 1
        }

        let target = try InMemorySecureSyncStore(syncSecretData: secretData)
        let healthy = try target.appendPrivateEvent(type: "Healthy", body: Data())
        let before = try target.exportSyncBundle()

        XCTAssertThrowsError(try target.importSyncBundle(bundle)) { error in
            XCTAssertTrue(error is SecureSyncStoreError)
        }
        XCTAssertEqual(target.activeEvents(), [healthy])
        XCTAssertEqual(try target.exportSyncBundle(), before)
    }

    func testCIDIsDeterministicPerCanonicalBytesAndCapIDIsRandom() throws {
        let store = InMemorySecureSyncStore()
        let bytes = Data("purchase-record-A".utf8)

        let first = try store.putPrivateObject(canonicalBytes: bytes)
        let second = try store.putPrivateObject(canonicalBytes: bytes)
        XCTAssertEqual(first.payloadCID, second.payloadCID)
        XCTAssertNotEqual(first.capID, second.capID)

        let other = try store.putPrivateObject(canonicalBytes: Data("purchase-record-B".utf8))
        XCTAssertNotEqual(other.payloadCID, first.payloadCID)
    }

    func testSealOpenRoundTrip() throws {
        let store = InMemorySecureSyncStore()
        let bytes = Data((0..<512).map { _ in UInt8.random(in: 0...255) })
        let ref = try store.putPrivateObject(canonicalBytes: bytes)
        XCTAssertEqual(try store.openPrivateObject(capID: ref.capID), bytes)
    }

    func testOpenUnknownThrows() {
        let store = InMemorySecureSyncStore()
        XCTAssertThrowsError(try store.openPrivateObject(capID: CapID("cap-deadbeef"))) { error in
            XCTAssertTrue(error is SecureSyncStoreError)
        }
    }

    func testCorrectVoidsOldEventAtomicallyAndRecordsCorrection() throws {
        let store = InMemorySecureSyncStore()
        let first = try store.appendPrivateEvent(type: "PurchaseAppend", body: Data("v1".utf8))
        let corrected = try store.putPrivateObject(canonicalBytes: Data("v2".utf8))
        let correction = try store.correct(oldEventRef: first, newPayloadCID: corrected.payloadCID)

        let active = store.activeEvents()
        XCTAssertFalse(active.contains(first))
        XCTAssertTrue(active.contains(correction))

        let correctedAgain = try store.putPrivateObject(canonicalBytes: Data("v3".utf8))
        XCTAssertThrowsError(
            try store.correct(oldEventRef: first, newPayloadCID: correctedAgain.payloadCID)
        ) { error in
            XCTAssertEqual(error as? SecureSyncStoreError, .unknownEvent(first))
        }
        XCTAssertEqual(store.activeEvents(), [correction])
    }

    func testCorrectionRejectsMissingOrTombstonedReplacementWithoutVoidingOriginal() throws {
        let store = InMemorySecureSyncStore()
        let original = try store.appendPrivateEvent(type: "PurchaseAppend", body: Data("v1".utf8))
        let missingCID = PayloadCID("cidv1-sha256-" + String(repeating: "a", count: 64))
        let beforeMissingCorrection = try store.exportSyncBundle()

        XCTAssertThrowsError(
            try store.correct(oldEventRef: original, newPayloadCID: missingCID)
        ) { error in
            XCTAssertEqual(
                error as? SecureSyncStoreError,
                .replacementObjectNotFound(missingCID)
            )
        }
        XCTAssertEqual(store.activeEvents(), [original])
        XCTAssertEqual(try store.exportSyncBundle(), beforeMissingCorrection)

        let tombstoned = try store.putPrivateObject(canonicalBytes: Data("deleted".utf8))
        try store.removePrivateObject(capID: tombstoned.capID)
        let beforeTombstonedCorrection = try store.exportSyncBundle()

        XCTAssertThrowsError(
            try store.correct(oldEventRef: original, newPayloadCID: tombstoned.payloadCID)
        ) { error in
            XCTAssertEqual(
                error as? SecureSyncStoreError,
                .replacementObjectNotFound(tombstoned.payloadCID)
            )
        }
        XCTAssertEqual(store.activeEvents(), [original])
        XCTAssertEqual(try store.exportSyncBundle(), beforeTombstonedCorrection)
    }

    func testCorrectionReplacementCannotBeRemovedWhileCorrectionIsActive() throws {
        let store = InMemorySecureSyncStore()
        let original = try store.appendPrivateEvent(type: "PurchaseAppend", body: Data("v1".utf8))
        let replacement = try store.putPrivateObject(canonicalBytes: Data("v2".utf8))
        let correction = try store.correct(
            oldEventRef: original,
            newPayloadCID: replacement.payloadCID
        )
        let beforeRemoval = try store.exportSyncBundle()

        XCTAssertThrowsError(try store.removePrivateObject(capID: replacement.capID)) { error in
            XCTAssertEqual(
                error as? SecureSyncStoreError,
                .replacementObjectNotFound(replacement.payloadCID)
            )
        }
        XCTAssertEqual(store.activeEvents(), [correction])
        XCTAssertEqual(try store.exportSyncBundle(), beforeRemoval)
        XCTAssertEqual(
            try store.openPrivateObject(capID: replacement.capID),
            Data("v2".utf8)
        )
    }

    func testAuthenticatedBundleRejectsActiveCorrectionWithoutReplacementAtomically() throws {
        let secretData = Data(repeating: 0x74, count: 32)
        let source = try InMemorySecureSyncStore(syncSecretData: secretData)
        let original = try source.appendPrivateEvent(type: "PurchaseAppend", body: Data("v1".utf8))
        let replacement = try source.putPrivateObject(canonicalBytes: Data("v2".utf8))
        _ = try source.correct(oldEventRef: original, newPayloadCID: replacement.payloadCID)
        let invalidBundle = try Self.resignedJSON(
            source.exportSyncBundle(),
            secretData: secretData
        ) { json in
            var objects = json["objects"] as? [[String: Any]] ?? []
            objects.removeAll { $0["cidLink"] as? String == replacement.payloadCID.value }
            json["objects"] = objects
        }

        let target = try InMemorySecureSyncStore(syncSecretData: secretData)
        let healthy = try target.putPrivateObject(canonicalBytes: Data("healthy".utf8))
        let beforeImport = try target.exportSyncBundle()
        for applyBundle in [target.replaceSyncBundle, target.importSyncBundle] {
            XCTAssertThrowsError(try applyBundle(invalidBundle)) { error in
                XCTAssertEqual(
                    error as? SecureSyncStoreError,
                    .replacementObjectNotFound(replacement.payloadCID)
                )
            }
            XCTAssertEqual(try target.exportSyncBundle(), beforeImport)
            XCTAssertEqual(
                try target.openPrivateObject(capID: healthy.capID),
                Data("healthy".utf8)
            )
        }
    }

    func testConcurrentCorrectionsConvergeToOneDeterministicActiveWinner() throws {
        let secretData = Data(repeating: 0x72, count: 32)
        let seed = try InMemorySecureSyncStore(syncSecretData: secretData)
        let original = try seed.appendPrivateEvent(type: "PurchaseAppend", body: Data("v1".utf8))
        let replacementA = try seed.putPrivateObject(canonicalBytes: Data("v2-a".utf8))
        let replacementB = try seed.putPrivateObject(canonicalBytes: Data("v2-b".utf8))
        let seedBundle = try seed.exportSyncBundle()

        let deviceA = try InMemorySecureSyncStore(syncSecretData: secretData)
        let deviceB = try InMemorySecureSyncStore(syncSecretData: secretData)
        try deviceA.replaceSyncBundle(seedBundle)
        try deviceB.replaceSyncBundle(seedBundle)
        let correctionA = try deviceA.correct(
            oldEventRef: original,
            newPayloadCID: replacementA.payloadCID
        )
        let correctionB = try deviceB.correct(
            oldEventRef: original,
            newPayloadCID: replacementB.payloadCID
        )
        let winner = correctionA.value > correctionB.value ? correctionA : correctionB
        let loser = winner == correctionA ? correctionB : correctionA

        let mergedAB = try InMemorySecureSyncStore(syncSecretData: secretData)
        try mergedAB.replaceSyncBundle(deviceA.exportSyncBundle())
        try mergedAB.importSyncBundle(deviceB.exportSyncBundle())
        let mergedBA = try InMemorySecureSyncStore(syncSecretData: secretData)
        try mergedBA.replaceSyncBundle(deviceB.exportSyncBundle())
        try mergedBA.importSyncBundle(deviceA.exportSyncBundle())

        XCTAssertEqual(mergedAB.activeEvents(), [winner])
        XCTAssertEqual(mergedBA.activeEvents(), [winner])
        XCTAssertEqual(try mergedAB.exportSyncBundle(), try mergedBA.exportSyncBundle())

        let json = try XCTUnwrap(
            JSONSerialization.jsonObject(with: mergedAB.exportSyncBundle()) as? [String: Any]
        )
        let ledger = try XCTUnwrap(json["ledger"] as? [[String: Any]])
        let voided = try XCTUnwrap(json["voided"] as? [String])
        XCTAssertEqual(ledger.count, 3, "both corrections remain in the audit ledger")
        XCTAssertTrue(voided.contains(loser.value))
    }

    func testLegacySequenceAliasCannotCorrectNativeEvent() throws {
        let store = InMemorySecureSyncStore()
        let native = try store.appendPrivateEvent(type: "PurchaseAppend", body: Data("native".utf8))
        let replacement = try store.putPrivateObject(canonicalBytes: Data("replacement".utf8))
        let before = try store.exportSyncBundle()

        XCTAssertThrowsError(
            try store.correct(
                oldEventRef: EventRef("seq:0"),
                newPayloadCID: replacement.payloadCID
            )
        )
        XCTAssertEqual(store.activeEvents(), [native])
        XCTAssertEqual(try store.exportSyncBundle(), before)
    }

    func testLegacySequenceAliasSelectsOnlyLegacyEventWhenSequenceCollides() throws {
        let secretData = Data(repeating: 0x73, count: 32)
        let source = try InMemorySecureSyncStore(syncSecretData: secretData)
        let native = try source.appendPrivateEvent(type: "PurchaseAppend", body: Data("native".utf8))
        let replacement = try source.putPrivateObject(canonicalBytes: Data("replacement".utf8))
        let mixedBundle = try Self.resignedJSON(
            source.exportSyncBundle(),
            secretData: secretData
        ) { json in
            var ledger = json["ledger"] as? [[String: Any]] ?? []
            ledger.append([
                "seq": 0,
                "type": "LegacyPurchaseAppend",
                "bodyB64": Data("legacy".utf8).base64EncodedString()
            ])
            json["ledger"] = ledger
            json["nextSeq"] = 1
        }
        let target = try InMemorySecureSyncStore(syncSecretData: secretData)
        try target.replaceSyncBundle(mixedBundle)

        let correction = try target.correct(
            oldEventRef: EventRef("seq:0"),
            newPayloadCID: replacement.payloadCID
        )

        XCTAssertEqual(Set(target.activeEvents()), Set([native, correction]))
    }

    func testCorrectUnknownThrows() {
        let store = InMemorySecureSyncStore()
        XCTAssertThrowsError(
            try store.correct(
                oldEventRef: EventRef("seq:999"),
                newPayloadCID: PayloadCID("cidv1-sha256-00")
            )
        ) { error in
            XCTAssertTrue(error is SecureSyncStoreError)
        }
    }

    func testCorrectionLimitFailureDoesNotVoidOriginalEvent() throws {
        let store = InMemorySecureSyncStore(
            bundleLimits: Self.testLimits(maxLedgerEventCount: 1)
        )
        let replacement = try store.putPrivateObject(canonicalBytes: Data("v2".utf8))
        let original = try store.appendPrivateEvent(
            type: "PurchaseAppend",
            body: Data("v1".utf8)
        )

        XCTAssertThrowsError(
            try store.correct(
                oldEventRef: original,
                newPayloadCID: replacement.payloadCID
            )
        ) { error in
            XCTAssertEqual(error as? SyncBundleError, .bundleResourceLimitExceeded(.ledgerEvents))
        }
        XCTAssertEqual(store.activeEvents(), [original])
    }

    func testSyncBundleRoundTripsObjectsIntoReplicaSharingHouseholdSecret() throws {
        let secret = SymmetricKey(size: .bits256)
        let source = try InMemorySecureSyncStore(syncSecret: secret)
        let ref = try source.putPrivateObject(canonicalBytes: Data("shared".utf8))
        _ = try source.appendPrivateEvent(type: "PurchaseAppend", body: Data("e".utf8))
        let bundle = try source.exportSyncBundle()

        let replica = try InMemorySecureSyncStore(syncSecret: secret)
        try replica.importSyncBundle(bundle)
        XCTAssertEqual(try replica.openPrivateObject(capID: ref.capID), Data("shared".utf8))
    }

    func testRepeatedSyncBundleImportDoesNotAmplifyLedger() throws {
        let secret = SymmetricKey(size: .bits256)
        let source = try InMemorySecureSyncStore(syncSecret: secret)
        let ref = try source.putPrivateObject(canonicalBytes: Data("shared".utf8))
        _ = try source.appendPrivateEvent(type: "PurchaseAppend", body: Data("e".utf8))
        let bundle = try source.exportSyncBundle()

        let replica = try InMemorySecureSyncStore(syncSecret: secret)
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
        let source = try InMemorySecureSyncStore(syncSecret: secret)
        _ = try source.putPrivateObject(canonicalBytes: Data("secret-bytes-secret-bytes".utf8))
        let tampered = Self.flipOneCiphertextByte(in: try source.exportSyncBundle())

        let replica = try InMemorySecureSyncStore(syncSecret: secret)
        let healthy = try replica.putPrivateObject(canonicalBytes: Data("healthy".utf8))
        let beforeIDs = Set(replica.storedCapIDs())

        XCTAssertThrowsError(try replica.importSyncBundle(tampered)) { error in
            XCTAssertTrue(error is SecureSyncStoreError)
        }
        XCTAssertEqual(try replica.openPrivateObject(capID: healthy.capID), Data("healthy".utf8))
        XCTAssertEqual(Set(replica.storedCapIDs()), beforeIDs)
    }

    func testWrongHouseholdSecretIsRejectedBeforeImportMutation() throws {
        let source = try InMemorySecureSyncStore(syncSecretData: Data(repeating: 1, count: 32))
        _ = try source.putPrivateObject(canonicalBytes: Data("private receipt".utf8))

        let replica = try InMemorySecureSyncStore(syncSecretData: Data(repeating: 2, count: 32))
        let healthy = try replica.putPrivateObject(canonicalBytes: Data("healthy".utf8))
        let beforeIDs = Set(replica.storedCapIDs())

        XCTAssertThrowsError(try replica.importSyncBundle(source.exportSyncBundle())) { error in
            XCTAssertTrue(error is SecureSyncStoreError)
        }
        XCTAssertEqual(try replica.openPrivateObject(capID: healthy.capID), Data("healthy".utf8))
        XCTAssertEqual(Set(replica.storedCapIDs()), beforeIDs)
    }

    func testMalformedObjectDoesNotPartiallyApplyTombstones() throws {
        let secret = SymmetricKey(size: .bits256)
        let replica = try InMemorySecureSyncStore(syncSecret: secret)
        let healthy = try replica.putPrivateObject(canonicalBytes: Data("healthy".utf8))
        let beforeIDs = Set(replica.storedCapIDs())

        let source = try InMemorySecureSyncStore(syncSecret: secret)
        _ = try source.putPrivateObject(canonicalBytes: Data("incoming".utf8))
        let malformed = Self.malformedBundle(
            from: try source.exportSyncBundle(),
            tombstoning: healthy.capID
        )

        XCTAssertThrowsError(try replica.importSyncBundle(malformed)) { error in
            XCTAssertEqual(error as? SecureSyncStoreError, .bundleAuthenticationFailed)
        }
        XCTAssertEqual(try replica.openPrivateObject(capID: healthy.capID), Data("healthy".utf8))
        XCTAssertEqual(Set(replica.storedCapIDs()), beforeIDs)
    }

    func testRelabeledObjectCannotOverwriteHealthyCapability() throws {
        let secret = SymmetricKey(size: .bits256)
        let replica = try InMemorySecureSyncStore(syncSecret: secret)
        let healthy = try replica.putPrivateObject(canonicalBytes: Data("healthy".utf8))
        let beforeIDs = Set(replica.storedCapIDs())

        let source = try InMemorySecureSyncStore(syncSecret: secret)
        _ = try source.putPrivateObject(canonicalBytes: Data("incoming".utf8))
        let relabeled = Self.relabelFirstObject(
            in: try source.exportSyncBundle(),
            as: healthy.capID
        )

        XCTAssertThrowsError(try replica.importSyncBundle(relabeled)) { error in
            XCTAssertTrue(error is SecureSyncStoreError)
        }
        XCTAssertEqual(try replica.openPrivateObject(capID: healthy.capID), Data("healthy".utf8))
        XCTAssertEqual(Set(replica.storedCapIDs()), beforeIDs)
    }

    func testDeletedObjectIsNotResurrectedByStaleBundle() throws {
        let secret = SymmetricKey(size: .bits256)
        let deviceA = try InMemorySecureSyncStore(syncSecret: secret)
        let ref = try deviceA.putPrivateObject(canonicalBytes: Data("receipt-X".utf8))
        let staleBundle = try deviceA.exportSyncBundle()  // snapshot taken before the delete

        // Partner (device B) picked up X from that snapshot.
        let deviceB = try InMemorySecureSyncStore(syncSecret: secret)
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

extension InMemorySecureSyncStoreTests {
    func testAuthenticatedManifestRejectsObjectOmissionBeforeExactReplacement() throws {
        let secretData = Data(repeating: 7, count: 32)
        let source = try InMemorySecureSyncStore(syncSecretData: secretData)
        _ = try source.putPrivateObject(canonicalBytes: Data("incoming".utf8))
        let bundle = try source.exportSyncBundle()
        let tampered = Self.mutatingJSON(bundle) { $0["objects"] = [] }
        XCTAssertNotEqual(tampered, bundle)

        let target = try InMemorySecureSyncStore(syncSecretData: secretData)
        let healthy = try target.putPrivateObject(canonicalBytes: Data("healthy".utf8))

        XCTAssertThrowsError(try target.replaceSyncBundle(tampered)) { error in
            XCTAssertEqual(error as? SecureSyncStoreError, .bundleAuthenticationFailed)
        }
        XCTAssertEqual(try target.openPrivateObject(capID: healthy.capID), Data("healthy".utf8))
    }

    func testAuthenticatedManifestRejectsInjectedTombstoneBeforeMerge() throws {
        let secretData = Data(repeating: 8, count: 32)
        let source = try InMemorySecureSyncStore(syncSecretData: secretData)
        _ = try source.putPrivateObject(canonicalBytes: Data("incoming".utf8))

        let target = try InMemorySecureSyncStore(syncSecretData: secretData)
        let healthy = try target.putPrivateObject(canonicalBytes: Data("healthy".utf8))
        let tampered = Self.mutatingJSON(try source.exportSyncBundle()) {
            $0["tombstones"] = [healthy.capID.value]
        }

        XCTAssertThrowsError(try target.importSyncBundle(tampered)) { error in
            XCTAssertEqual(error as? SecureSyncStoreError, .bundleAuthenticationFailed)
        }
        XCTAssertEqual(try target.openPrivateObject(capID: healthy.capID), Data("healthy".utf8))
    }

    func testAuthenticatedManifestRejectsMaximumNextSequenceWithoutCrashing() throws {
        let secretData = Data(repeating: 9, count: 32)
        let source = try InMemorySecureSyncStore(syncSecretData: secretData)
        let bundle = try source.exportSyncBundle()
        let malicious = try Self.resignedJSON(bundle, secretData: secretData) {
            $0["nextSeq"] = NSNumber(value: UInt64.max)
        }

        let target = try InMemorySecureSyncStore(syncSecretData: secretData)
        XCTAssertThrowsError(try target.importSyncBundle(malicious)) { error in
            XCTAssertEqual(error as? SecureSyncStoreError, .malformedBundle)
        }
    }

    func testLegacyMigrationIgnoresUnauthenticatedSequenceAndDestructiveMetadata() throws {
        let secretData = Data(repeating: 19, count: 32)
        let source = try InMemorySecureSyncStore(syncSecretData: secretData)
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

        let target = try InMemorySecureSyncStore(syncSecretData: secretData)
        let migrated = try target.migrateLegacySyncBundle(poisoned)

        XCTAssertEqual(try target.openPrivateObject(capID: incoming.capID), Data("incoming".utf8))
        XCTAssertTrue(target.activeEvents().isEmpty)
        XCTAssertTrue(
            try target.appendPrivateEvent(type: "first-trusted-event", body: Data())
                .value.hasPrefix("evt-v1-")
        )

        let replica = try InMemorySecureSyncStore(syncSecretData: secretData)
        try replica.replaceSyncBundle(migrated)
        XCTAssertEqual(try replica.openPrivateObject(capID: incoming.capID), Data("incoming".utf8))
        XCTAssertTrue(replica.activeEvents().isEmpty)
    }

    func testAuthenticatedSparseNearExhaustionSequenceIsRejectedBeforeMutation() throws {
        let secretData = Data(repeating: 20, count: 32)
        let source = try InMemorySecureSyncStore(syncSecretData: secretData)
        let sparseNearExhaustion = try Self.resignedJSON(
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
        let target = try InMemorySecureSyncStore(syncSecretData: secretData)
        let healthy = try target.appendPrivateEvent(type: "Healthy", body: Data())
        let before = try target.exportSyncBundle()

        XCTAssertThrowsError(try target.importSyncBundle(sparseNearExhaustion)) { error in
            XCTAssertEqual(error as? SecureSyncStoreError, .malformedBundle)
        }
        XCTAssertEqual(target.activeEvents(), [healthy])
        XCTAssertEqual(try target.exportSyncBundle(), before)
    }

    func testLegacyMigrationReturnsAuthenticatedBundleWithSameObjects() throws {
        let secretData = Data(repeating: 10, count: 32)
        let source = try InMemorySecureSyncStore(syncSecretData: secretData)
        let ref = try source.putPrivateObject(canonicalBytes: Data("legacy receipt".utf8))
        let legacy = Self.legacyJSON(from: try source.exportSyncBundle())

        let migratedStore = try InMemorySecureSyncStore(syncSecretData: secretData)
        let migrated = try migratedStore.migrateLegacySyncBundle(legacy)
        XCTAssertEqual(
            try migratedStore.openPrivateObject(capID: ref.capID),
            Data("legacy receipt".utf8)
        )

        let replica = try InMemorySecureSyncStore(syncSecretData: secretData)
        try replica.importSyncBundle(migrated)
        XCTAssertEqual(try replica.openPrivateObject(capID: ref.capID), Data("legacy receipt".utf8))
    }

    func testLegacyMigrationRejectsObjectStateWithoutMutation() throws {
        let secretData = Data(repeating: 31, count: 32)
        let incoming = try InMemorySecureSyncStore(syncSecretData: secretData)
        _ = try incoming.putPrivateObject(canonicalBytes: Data("incoming".utf8))
        let legacy = Self.legacyJSON(from: try incoming.exportSyncBundle())

        let target = try InMemorySecureSyncStore(syncSecretData: secretData)
        let healthy = try target.putPrivateObject(canonicalBytes: Data("healthy".utf8))
        let before = try target.exportSyncBundle()

        XCTAssertThrowsError(try target.migrateLegacySyncBundle(legacy)) { error in
            XCTAssertEqual(
                error as? SecureSyncStoreError,
                .legacyMigrationRequiresEmptyStore
            )
        }
        XCTAssertEqual(try target.exportSyncBundle(), before)
        XCTAssertEqual(try target.openPrivateObject(capID: healthy.capID), Data("healthy".utf8))
    }

    func testLegacyMigrationRejectsLedgerStateWithoutMutation() throws {
        let secretData = Data(repeating: 32, count: 32)
        let incoming = try InMemorySecureSyncStore(syncSecretData: secretData)
        let legacy = Self.legacyJSON(from: try incoming.exportSyncBundle())

        let target = try InMemorySecureSyncStore(syncSecretData: secretData)
        _ = try target.appendPrivateEvent(type: "existing", body: Data())
        let before = try target.exportSyncBundle()

        XCTAssertThrowsError(try target.migrateLegacySyncBundle(legacy)) { error in
            XCTAssertEqual(
                error as? SecureSyncStoreError,
                .legacyMigrationRequiresEmptyStore
            )
        }
        XCTAssertEqual(try target.exportSyncBundle(), before)
    }

    func testLegacyMigrationPreservesTombstoneAgainstStaleBundle() throws {
        let secretData = Data(repeating: 33, count: 32)
        let staleSource = try InMemorySecureSyncStore(syncSecretData: secretData)
        let stale = try staleSource.putPrivateObject(canonicalBytes: Data("deleted".utf8))
        let authenticated = try staleSource.exportSyncBundle()
        let legacy = Self.legacyJSON(from: authenticated)

        let target = try InMemorySecureSyncStore(syncSecretData: secretData)
        try target.replaceSyncBundle(authenticated)
        try target.removePrivateObject(capID: stale.capID)
        let before = try target.exportSyncBundle()

        XCTAssertThrowsError(try target.migrateLegacySyncBundle(legacy)) { error in
            XCTAssertEqual(
                error as? SecureSyncStoreError,
                .legacyMigrationRequiresEmptyStore
            )
        }
        XCTAssertEqual(try target.exportSyncBundle(), before)
        try target.importLegacySyncBundle(legacy)
        XCTAssertThrowsError(try target.openPrivateObject(capID: stale.capID)) { error in
            XCTAssertEqual(error as? SecureSyncStoreError, .objectNotFound(stale.capID))
        }
    }

    func testConcurrentLegacyMigrationsCommitAndReturnOneExactState() async throws {
        let secretData = Data(repeating: 34, count: 32)
        let firstSource = try InMemorySecureSyncStore(syncSecretData: secretData)
        _ = try firstSource.putPrivateObject(canonicalBytes: Data("first".utf8))
        let first = Self.legacyJSON(from: try firstSource.exportSyncBundle())
        let secondSource = try InMemorySecureSyncStore(syncSecretData: secretData)
        _ = try secondSource.putPrivateObject(canonicalBytes: Data("second".utf8))
        let second = Self.legacyJSON(from: try secondSource.exportSyncBundle())
        let target = try InMemorySecureSyncStore(syncSecretData: secretData)

        let outcomes = await withTaskGroup(
            of: LegacyMigrationRaceOutcome.self,
            returning: [LegacyMigrationRaceOutcome].self
        ) { group in
            for bundle in [first, second] {
                group.addTask {
                    do {
                        return .success(try target.migrateLegacySyncBundle(bundle))
                    } catch SecureSyncStoreError.legacyMigrationRequiresEmptyStore {
                        return .requiresEmptyStore
                    } catch {
                        return .unexpectedFailure(String(describing: error))
                    }
                }
            }
            var collected: [LegacyMigrationRaceOutcome] = []
            for await outcome in group {
                collected.append(outcome)
            }
            return collected
        }

        let successes = outcomes.compactMap { outcome -> Data? in
            guard case .success(let bundle) = outcome else { return nil }
            return bundle
        }
        let rejected = outcomes.filter { outcome in
            guard case .requiresEmptyStore = outcome else { return false }
            return true
        }
        let unexpectedFailures = outcomes.compactMap { outcome -> String? in
            guard case .unexpectedFailure(let description) = outcome else { return nil }
            return description
        }
        XCTAssertEqual(successes.count, 1)
        XCTAssertEqual(rejected.count, 1)
        XCTAssertTrue(unexpectedFailures.isEmpty, "Unexpected errors: \(unexpectedFailures)")
        XCTAssertEqual(try XCTUnwrap(successes.first), try target.exportSyncBundle())
    }

    func testLegacyRollingImportAddsObjectsButIgnoresUnauthenticatedTombstones() throws {
        let secretData = Data(repeating: 11, count: 32)
        let source = try InMemorySecureSyncStore(syncSecretData: secretData)
        let incoming = try source.putPrivateObject(canonicalBytes: Data("incoming".utf8))

        let target = try InMemorySecureSyncStore(syncSecretData: secretData)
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
        let source = InMemorySecureSyncStore()
        _ = try source.putPrivateObject(canonicalBytes: Data("receipt".utf8))

        let decoded = try JSONDecoder().decode(LegacyBundleView.self, from: source.exportSyncBundle())

        XCTAssertEqual(decoded.objects.count, 1)
        XCTAssertEqual(decoded.nextSeq, 0)
    }

    func testTamperedAuthenticatedBundleCannotFallbackToLegacyMigration() throws {
        let secretData = Data(repeating: 15, count: 32)
        let source = try InMemorySecureSyncStore(syncSecretData: secretData)
        _ = try source.putPrivateObject(canonicalBytes: Data("receipt".utf8))
        let tampered = Self.mutatingJSON(try source.exportSyncBundle()) {
            $0["objects"] = []
        }

        let target = try InMemorySecureSyncStore(syncSecretData: secretData)
        XCTAssertThrowsError(try target.migrateLegacySyncBundle(tampered)) { error in
            XCTAssertEqual(error as? SecureSyncStoreError, .bundleAuthenticationFailed)
        }
    }

    func testPartialV2MarkersNeverQualifyAsLegacy() throws {
        let source = try InMemorySecureSyncStore(syncSecretData: Data(repeating: 16, count: 32))
        let bundle = try source.exportSyncBundle()
        let missingTag = Self.mutatingJSON(bundle) {
            $0.removeValue(forKey: "authenticationTagB64")
        }
        let missingVersion = Self.mutatingJSON(bundle) {
            $0.removeValue(forKey: "version")
        }

        for malformed in [missingTag, missingVersion] {
            XCTAssertThrowsError(try source.migrateLegacySyncBundle(malformed)) { error in
                XCTAssertEqual(error as? SecureSyncStoreError, .bundleAuthenticationFailed)
            }
        }
    }

    func testFutureAuthenticatedBundleVersionNeverQualifiesAsLegacy() throws {
        let source = try InMemorySecureSyncStore(syncSecretData: Data(repeating: 17, count: 32))
        let future = Self.mutatingJSON(try source.exportSyncBundle()) {
            $0["version"] = 3
        }

        XCTAssertThrowsError(try source.replaceSyncBundle(future)) { error in
            XCTAssertEqual(error as? SecureSyncStoreError, .bundleAuthenticationFailed)
        }
        XCTAssertThrowsError(try source.migrateLegacySyncBundle(future)) { error in
            XCTAssertEqual(error as? SecureSyncStoreError, .bundleAuthenticationFailed)
        }
    }

    func testEmptyAuthenticatedBundleHasStableCrossPlatformWireFixture() throws {
        let store = try InMemorySecureSyncStore(syncSecretData: Data(repeating: 18, count: 32))
        let expected = [
            "{\"authenticationTagB64\":\"KqlduRYhW6Y2LXkWe+h1OyeL19cOklxltPNNFdoRtzY=\",",
            "\"ledger\":[],\"nextSeq\":0,\"objects\":[],\"tombstones\":[],\"version\":2,\"voided\":[]}"
        ].joined()

        XCTAssertEqual(try store.exportSyncBundle(), Data(expected.utf8))
    }

    func testOversizedEncodedBundleIsRejectedBeforeDecodeWithoutMutation() throws {
        let secretData = Data(repeating: 21, count: 32)
        let encodedLimit = 512
        let target = try InMemorySecureSyncStore(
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

    func testAuthenticatedObjectCountIsRejectedBeforeElementDecoding() throws {
        let target = try InMemorySecureSyncStore(
            syncSecretData: Data(repeating: 33, count: 32),
            bundleLimits: Self.testLimits(maxObjectCount: 1)
        )
        let denseMalformedObjects = Self.authenticatedJSON(objects: "[{},{}]")

        XCTAssertThrowsError(try target.importSyncBundle(denseMalformedObjects)) { error in
            XCTAssertEqual(error as? SyncBundleError, .bundleResourceLimitExceeded(.objects))
        }
    }

    func testEscapedLedgerKeyCannotBypassPredecodeCountLimit() throws {
        let target = try InMemorySecureSyncStore(
            syncSecretData: Data(repeating: 37, count: 32),
            bundleLimits: Self.testLimits(maxLedgerEventCount: 1)
        )
        let denseMalformedLedger = Self.authenticatedJSON(
            ledgerKey: #"ledg\u0065r"#,
            ledger: "[{},{}]"
        )

        XCTAssertThrowsError(try target.importSyncBundle(denseMalformedLedger)) { error in
            XCTAssertEqual(
                error as? SyncBundleError,
                .bundleResourceLimitExceeded(.ledgerEvents)
            )
        }
    }

    func testUnauthenticatedUnknownContainerIsRejectedBeforeDecoding() throws {
        let secretData = Data(repeating: 38, count: 32)
        let source = try InMemorySecureSyncStore(syncSecretData: secretData)
        let bundle = try XCTUnwrap(String(data: source.exportSyncBundle(), encoding: .utf8))
        let injected = Data(
            bundle.replacingOccurrences(
                of: "{", with: "{\"ignored\":[{},{}],", options: [],
                range: bundle.startIndex..<bundle.index(after: bundle.startIndex)
            ).utf8
        )
        let target = try InMemorySecureSyncStore(syncSecretData: secretData)

        XCTAssertThrowsError(try target.importSyncBundle(injected)) { error in
            XCTAssertEqual(error as? SecureSyncStoreError, .bundleAuthenticationFailed)
        }
    }

    func testDuplicateRootKeyIsRejectedBeforeDecoding() throws {
        let target = try InMemorySecureSyncStore(
            syncSecretData: Data(repeating: 41, count: 32),
            bundleLimits: Self.testLimits()
        )
        let json = try XCTUnwrap(
            String(data: Self.authenticatedJSON(), encoding: .utf8)
        )
        let duplicated = Data(
            json.replacingOccurrences(
                of: #""objects":[]"#,
                with: #""objects":[],"objects":[]"#
            ).utf8
        )

        XCTAssertThrowsError(try target.importSyncBundle(duplicated)) { error in
            XCTAssertEqual(error as? SecureSyncStoreError, .bundleAuthenticationFailed)
        }
    }

    func testLegacyObjectCountIsRejectedBeforeFoundationMaterialization() throws {
        let target = try InMemorySecureSyncStore(
            syncSecretData: Data(repeating: 34, count: 32),
            bundleLimits: Self.testLimits(maxObjectCount: 1)
        )
        let denseMalformedObjects = Self.legacyJSON(objects: "[{},{}]")

        XCTAssertThrowsError(try target.migrateLegacySyncBundle(denseMalformedObjects)) { error in
            XCTAssertEqual(error as? SyncBundleError, .bundleResourceLimitExceeded(.objects))
        }
    }

    func testLegacyNullTombstonesRemainMigratable() throws {
        let secretData = Data(repeating: 40, count: 32)
        let source = try InMemorySecureSyncStore(syncSecretData: secretData)
        let incoming = try source.putPrivateObject(canonicalBytes: Data("incoming".utf8))
        let legacy = Self.mutatingJSON(
            Self.legacyJSON(from: try source.exportSyncBundle())
        ) {
            $0["tombstones"] = NSNull()
        }
        let target = try InMemorySecureSyncStore(syncSecretData: secretData)

        _ = try target.migrateLegacySyncBundle(legacy)

        XCTAssertEqual(
            try target.openPrivateObject(capID: incoming.capID),
            Data("incoming".utf8)
        )
    }

    func testIdentifierLengthIsRejectedBeforeObjectDecoding() throws {
        let target = try InMemorySecureSyncStore(
            syncSecretData: Data(repeating: 35, count: 32),
            bundleLimits: Self.testLimits(maxObjectBytes: 64)
        )
        let oversizedIdentifier = String(repeating: "a", count: 257)
        let malformedObject = Self.authenticatedJSON(
            objects: "[{\"capID\":\"\(oversizedIdentifier)\"}]"
        )

        XCTAssertThrowsError(try target.importSyncBundle(malformedObject)) { error in
            XCTAssertEqual(
                error as? SyncBundleError,
                .bundleResourceLimitExceeded(.identifierBytes)
            )
        }
    }

    func testCumulativeObjectBytesAreBoundedBeforeObjectDecoding() throws {
        let target = try InMemorySecureSyncStore(
            syncSecretData: Data(repeating: 39, count: 32),
            bundleLimits: Self.testLimits(
                maxObjectCount: 3,
                maxObjectBytes: 64,
                maxCumulativeObjectBytes: 4
            )
        )
        let malformedObjects = Self.authenticatedJSON(
            objects: [
                "[{\"capID\":\"a\",\"cidLink\":\"b\",\"combinedB64\":\"AAAAAA==\"}",
                ",{\"capID\":\"c\",\"cidLink\":\"d\",\"combinedB64\":\"AAAAAA==\"}",
                ",{\"capID\":\"e\",\"cidLink\":\"f\",\"combinedB64\":\"AAAAAA==\"}]"
            ].joined()
        )

        XCTAssertThrowsError(try target.importSyncBundle(malformedObjects)) { error in
            XCTAssertEqual(
                error as? SyncBundleError,
                .bundleResourceLimitExceeded(.cumulativeObjectBytes)
            )
        }
    }

    func testPreflightCountsDecodedBase64BytesBeforeFoundationMaterialization() throws {
        let limits = Self.testLimits(
            maxObjectCount: 3,
            maxObjectBytes: 64,
            maxCumulativeObjectBytes: 4
        )
        let encodedAtOldAllowance = Self.authenticatedJSON(
            objects: [
                "[{\"capID\":\"a\",\"cidLink\":\"b\",\"combinedB64\":\"AAAAAA==\"}",
                ",{\"capID\":\"c\",\"cidLink\":\"d\",\"combinedB64\":\"AAAAAA==\"}",
                ",{\"capID\":\"e\",\"cidLink\":\"f\",\"combinedB64\":\"AAAA\"}]"
            ].joined()
        )

        XCTAssertThrowsError(
            try SyncBundleJSONPreflight.validate(
                encodedAtOldAllowance,
                limits: limits,
                maximumEventBodyEncodedBytes: 1_128
            )
        ) { error in
            XCTAssertEqual(
                error as? SyncBundleError,
                .bundleResourceLimitExceeded(.cumulativeObjectBytes)
            )
        }
    }

    func testEventBodyLengthIsRejectedBeforeLedgerElementDecoding() throws {
        let target = try InMemorySecureSyncStore(
            syncSecretData: Data(repeating: 36, count: 32),
            bundleLimits: Self.testLimits()
        )
        let oversizedBody = String(repeating: "A", count: 1_129)
        let malformedLedger = Self.authenticatedJSON(
            ledger: "[{\"bodyB64\":\"\(oversizedBody)\"}]"
        )

        XCTAssertThrowsError(try target.importSyncBundle(malformedLedger)) { error in
            XCTAssertEqual(
                error as? SyncBundleError,
                .bundleResourceLimitExceeded(.eventBodyBytes)
            )
        }
    }

    func testGeneratedObjectIdentifiersRespectConfiguredLimit() throws {
        let limits = Self.testLimits(maxIdentifierBytes: 35)
        let store = try InMemorySecureSyncStore(
            syncSecretData: Data(repeating: 42, count: 32),
            bundleLimits: limits
        )
        let before = try store.exportSyncBundle()

        XCTAssertThrowsError(
            try store.putPrivateObject(canonicalBytes: Data("receipt".utf8))
        ) { error in
            XCTAssertEqual(
                error as? SyncBundleError,
                .bundleResourceLimitExceeded(.identifierBytes)
            )
        }
        XCTAssertTrue(store.storedCapIDs().isEmpty)
        XCTAssertEqual(try store.exportSyncBundle(), before)
    }

    func testInvalidLimitConfigurationFailsRecoverably() throws {
        let disabled = SyncBundleLimits(
            maxEncodedBytes: -1,
            maxObjectCount: 0,
            maxLedgerEventCount: -1,
            maxMetadataEntryCount: 0,
            maxIdentifierBytes: -1,
            maxObjectBytes: 0,
            maxCumulativeObjectBytes: -1,
            maxEventBodyEncodedBytes: 0
        )
        XCTAssertEqual(disabled.maxEncodedBytes, 0)
        XCTAssertEqual(disabled.maxObjectCount, 0)
        XCTAssertEqual(disabled.maxLedgerEventCount, 0)
        XCTAssertEqual(disabled.maxMetadataEntryCount, 0)
        XCTAssertEqual(disabled.maxIdentifierBytes, 0)
        XCTAssertEqual(disabled.maxObjectBytes, 0)
        XCTAssertEqual(disabled.maxCumulativeObjectBytes, 0)
        XCTAssertEqual(disabled.maxEventBodyEncodedBytes, 0)

        let disabledStore = try InMemorySecureSyncStore(
            syncSecretData: Data(repeating: 44, count: 32),
            bundleLimits: disabled
        )
        XCTAssertThrowsError(
            try disabledStore.putPrivateObject(canonicalBytes: Data([0x41]))
        ) { error in
            XCTAssertEqual(
                error as? SyncBundleError,
                .bundleResourceLimitExceeded(.objectBytes)
            )
        }
        XCTAssertThrowsError(
            try disabledStore.appendPrivateEvent(type: "Event", body: Data())
        ) { error in
            XCTAssertEqual(
                error as? SyncBundleError,
                .bundleResourceLimitExceeded(.ledgerEvents)
            )
        }
        XCTAssertThrowsError(try disabledStore.exportSyncBundle()) { error in
            XCTAssertEqual(
                error as? SyncBundleError,
                .bundleResourceLimitExceeded(.encodedBytes)
            )
        }

        let subOverheadStore = try InMemorySecureSyncStore(
            syncSecretData: Data(repeating: 45, count: 32),
            bundleLimits: Self.testLimits(maxObjectBytes: 27)
        )
        XCTAssertThrowsError(
            try subOverheadStore.putPrivateObject(canonicalBytes: Data())
        ) { error in
            XCTAssertEqual(
                error as? SyncBundleError,
                .bundleResourceLimitExceeded(.objectBytes)
            )
        }
    }

    func testProtectedEventPlaintextLimitIsEnforcedAfterDecryption() throws {
        let secretData = Data(repeating: 43, count: 32)
        let limits = Self.testLimits(maxEventBodyEncodedBytes: 1_024)

        let boundarySource = try InMemorySecureSyncStore(syncSecretData: secretData)
        let boundaryEvent = try boundarySource.appendPrivateEvent(
            type: "Boundary",
            body: Data(repeating: 0x41, count: 768)
        )
        let boundaryTarget = try InMemorySecureSyncStore(
            syncSecretData: secretData,
            bundleLimits: limits
        )
        try boundaryTarget.replaceSyncBundle(boundarySource.exportSyncBundle())
        XCTAssertEqual(boundaryTarget.activeEvents(), [boundaryEvent])

        let oversizedSource = try InMemorySecureSyncStore(syncSecretData: secretData)
        _ = try oversizedSource.appendPrivateEvent(
            type: "Oversized",
            body: Data(repeating: 0x42, count: 769)
        )
        let target = try InMemorySecureSyncStore(
            syncSecretData: secretData,
            bundleLimits: limits
        )
        let healthy = try target.appendPrivateEvent(type: "Healthy", body: Data())
        let before = try target.exportSyncBundle()

        XCTAssertThrowsError(
            try target.importSyncBundle(oversizedSource.exportSyncBundle())
        ) { error in
            XCTAssertEqual(
                error as? SyncBundleError,
                .bundleResourceLimitExceeded(.eventBodyBytes)
            )
        }
        XCTAssertEqual(target.activeEvents(), [healthy])
        XCTAssertEqual(try target.exportSyncBundle(), before)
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
        let source = try InMemorySecureSyncStore(syncSecretData: secretData)
        _ = try source.putPrivateObject(canonicalBytes: Data("one".utf8))
        _ = try source.putPrivateObject(canonicalBytes: Data("two".utf8))

        let target = try InMemorySecureSyncStore(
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
        let source = try InMemorySecureSyncStore(syncSecretData: secretData, bundleLimits: limits)
        _ = try source.putPrivateObject(canonicalBytes: Data("source".utf8))
        let target = try InMemorySecureSyncStore(syncSecretData: secretData, bundleLimits: limits)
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
        let source = try InMemorySecureSyncStore(syncSecretData: secretData, bundleLimits: limits)
        _ = try source.putPrivateObject(canonicalBytes: Data(repeating: 0x41, count: 260))
        let sourceBundle = try source.exportSyncBundle()

        let target = try InMemorySecureSyncStore(syncSecretData: secretData, bundleLimits: limits)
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
        let store = try InMemorySecureSyncStore(
            syncSecretData: Data(repeating: 30, count: 32),
            bundleLimits: limits
        )
        _ = try store.putPrivateObject(canonicalBytes: Data(repeating: 0x43, count: 260))
        let beforeBundle = try store.exportSyncBundle()
        let beforeIDs = Set(store.storedCapIDs())

        XCTAssertThrowsError(
            try store.putPrivateObject(canonicalBytes: Data(repeating: 0x44, count: 260))
        ) { error in
            XCTAssertEqual(
                error as? SyncBundleError,
                .bundleResourceLimitExceeded(.encodedBytes)
            )
        }
        XCTAssertEqual(Set(store.storedCapIDs()), beforeIDs)
        XCTAssertEqual(try store.exportSyncBundle(), beforeBundle)
    }

    func testLocalEventAppendCannotMakeStateUnexportable() throws {
        let secretData = Data(repeating: 31, count: 32)
        let firstBody = Data(repeating: 0x45, count: 96)
        let secondBody = Data(repeating: 0x46, count: 96)
        let measuring = try InMemorySecureSyncStore(syncSecretData: secretData)
        _ = try measuring.appendPrivateEvent(type: "PurchaseAppend", body: firstBody)
        let oneEventSize = try measuring.exportSyncBundle().count
        _ = try measuring.appendPrivateEvent(type: "PurchaseAppend", body: secondBody)
        let twoEventSize = try measuring.exportSyncBundle().count
        XCTAssertGreaterThan(twoEventSize, oneEventSize)
        let encodedLimit = oneEventSize + ((twoEventSize - oneEventSize) / 2)

        let store = try InMemorySecureSyncStore(
            syncSecretData: secretData,
            bundleLimits: Self.testLimits(maxEncodedBytes: encodedLimit)
        )
        let first = try store.appendPrivateEvent(type: "PurchaseAppend", body: firstBody)
        let beforeBundle = try store.exportSyncBundle()

        XCTAssertThrowsError(
            try store.appendPrivateEvent(type: "PurchaseAppend", body: secondBody)
        ) { error in
            XCTAssertEqual(
                error as? SyncBundleError,
                .bundleResourceLimitExceeded(.encodedBytes)
            )
        }
        XCTAssertEqual(store.activeEvents(), [first])
        XCTAssertEqual(try store.exportSyncBundle(), beforeBundle)
    }

    func testCorrectionEncodedSizeFailureDoesNotVoidOriginalEvent() throws {
        let secretData = Data(repeating: 32, count: 32)
        let body = Data(repeating: 0x47, count: 64)
        let replacementBytes = Data("replacement".utf8)
        let measuring = try InMemorySecureSyncStore(syncSecretData: secretData)
        let measuredReplacement = try measuring.putPrivateObject(canonicalBytes: replacementBytes)
        let measuredOriginal = try measuring.appendPrivateEvent(type: "PurchaseAppend", body: body)
        let originalSize = try measuring.exportSyncBundle().count
        _ = try measuring.correct(
            oldEventRef: measuredOriginal,
            newPayloadCID: measuredReplacement.payloadCID
        )
        let correctedSize = try measuring.exportSyncBundle().count
        XCTAssertGreaterThan(correctedSize, originalSize)
        let encodedLimit = originalSize + ((correctedSize - originalSize) / 2)

        let store = try InMemorySecureSyncStore(
            syncSecretData: secretData,
            bundleLimits: Self.testLimits(maxEncodedBytes: encodedLimit)
        )
        let replacement = try store.putPrivateObject(canonicalBytes: replacementBytes)
        let original = try store.appendPrivateEvent(type: "PurchaseAppend", body: body)
        let beforeBundle = try store.exportSyncBundle()

        XCTAssertThrowsError(
            try store.correct(oldEventRef: original, newPayloadCID: replacement.payloadCID)
        ) { error in
            XCTAssertEqual(
                error as? SyncBundleError,
                .bundleResourceLimitExceeded(.encodedBytes)
            )
        }
        XCTAssertEqual(store.activeEvents(), [original])
        XCTAssertEqual(try store.exportSyncBundle(), beforeBundle)
    }

    func testCumulativeObjectLimitAppliesToLocalWritesAndMergedState() throws {
        let secretData = Data(repeating: 26, count: 32)
        let limits = Self.testLimits(
            maxObjectBytes: 64,
            maxCumulativeObjectBytes: 90
        )
        let source = try InMemorySecureSyncStore(syncSecretData: secretData, bundleLimits: limits)
        _ = try source.putPrivateObject(canonicalBytes: Data(repeating: 0x43, count: 30))
        let target = try InMemorySecureSyncStore(syncSecretData: secretData, bundleLimits: limits)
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
        let source = try InMemorySecureSyncStore(syncSecretData: secretData)
        _ = try source.putPrivateObject(canonicalBytes: Data(repeating: 0x41, count: 64))

        let target = try InMemorySecureSyncStore(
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
        let source = try InMemorySecureSyncStore(syncSecretData: secretData, bundleLimits: limits)
        let ref = try source.putPrivateObject(canonicalBytes: Data(repeating: 0x42, count: 36))
        let bundle = try source.exportSyncBundle()

        let target = try InMemorySecureSyncStore(syncSecretData: secretData, bundleLimits: limits)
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

    private static func authenticatedJSON(
        objects: String = "[]",
        ledgerKey: String = "ledger",
        ledger: String = "[]"
    ) -> Data {
        let fields = [
            #""authenticationTagB64":"""#,
            "\"\(ledgerKey)\":\(ledger)",
            #""nextSeq":0"#,
            "\"objects\":\(objects)",
            #""tombstones":[]"#,
            #""version":2"#,
            #""voided":[]"#
        ]
        return Data(("{" + fields.joined(separator: ",") + "}").utf8)
    }

    private static func legacyJSON(objects: String) -> Data {
        let fields = [
            #""ledger":[]"#,
            #""nextSeq":0"#,
            "\"objects\":\(objects)",
            #""tombstones":[]"#,
            #""voided":[]"#
        ]
        return Data(("{" + fields.joined(separator: ",") + "}").utf8)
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

    private static func firstProtectedEventID(in bundle: Data) throws -> String {
        let json = try XCTUnwrap(
            JSONSerialization.jsonObject(with: bundle) as? [String: Any]
        )
        let ledger = try XCTUnwrap(json["ledger"] as? [[String: Any]])
        let encodedBody = try XCTUnwrap(ledger.first?["bodyB64"] as? String)
        let envelope = try XCTUnwrap(Data(base64Encoded: encodedBody))
        let magic = Data("radish-ledger-v1".utf8)
        XCTAssertTrue(envelope.starts(with: magic))
        let eventIDStart = magic.count + 1
        let eventIDEnd = eventIDStart + 32
        guard envelope.count >= eventIDEnd else { throw SecureSyncStoreError.malformedBundle }
        return envelope[eventIDStart..<eventIDEnd]
            .map { String(format: "%02x", $0) }
            .joined()
    }

    private static func protectedEventBody(
        secretData: Data,
        eventID: String,
        seq: UInt64,
        type: String,
        body: Data
    ) throws -> String {
        let eventIDBytes = try XCTUnwrap(hexData(eventID))
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: secretData),
            salt: Data(eventID.utf8),
            info: Data("radish/ledger/event/key/v1".utf8),
            outputByteCount: 32
        )
        let nonceBytes = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: secretData),
            salt: Data(eventID.utf8),
            info: Data("radish/ledger/event/nonce/v1".utf8),
            outputByteCount: 12
        ).withUnsafeBytes { Data($0) }
        let aad = try JSONSerialization.data(
            withJSONObject: [
                "eventID": eventID,
                "kind": "radish-ledger-event",
                "origin": "native",
                "seq": NSNumber(value: seq),
                "type": type,
                "version": 1
            ],
            options: [.sortedKeys]
        )
        let box = try AES.GCM.seal(
            body,
            using: key,
            nonce: try AES.GCM.Nonce(data: nonceBytes),
            authenticating: aad
        )
        var envelope = Data("radish-ledger-v1".utf8)
        envelope.append(0)
        envelope.append(eventIDBytes)
        envelope.append(try XCTUnwrap(box.combined))
        return envelope.base64EncodedString()
    }

    private static func sealedObjectBody(
        secretData: Data,
        capID: CapID,
        cid: PayloadCID,
        body: Data
    ) throws -> Data {
        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: secretData),
            salt: Data(capID.value.utf8),
            info: Data("radish/encrypted-object/v2".utf8) + Data(cid.value.utf8),
            outputByteCount: 44
        ).withUnsafeBytes { Data($0) }
        let box = try AES.GCM.seal(
            body,
            using: SymmetricKey(data: derived.prefix(32)),
            nonce: try AES.GCM.Nonce(data: derived.suffix(12)),
            authenticating: Data(capID.value.utf8) + Data(cid.value.utf8)
        )
        return try XCTUnwrap(box.combined)
    }

    private static func hexData(_ value: String) -> Data? {
        guard value.utf8.count.isMultiple(of: 2) else { return nil }
        let bytes = Array(value.utf8)
        var result = Data(capacity: bytes.count / 2)
        for index in stride(from: 0, to: bytes.count, by: 2) {
            guard let high = hexNibble(bytes[index]),
                let low = hexNibble(bytes[index + 1])
            else { return nil }
            result.append((high << 4) | low)
        }
        return result
    }

    private static func hexNibble(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 48...57: byte - 48
        case 65...70: byte - 55
        case 97...102: byte - 87
        default: nil
        }
    }

    private static func testLimits(
        maxEncodedBytes: Int = 16_384,
        maxObjectCount: Int = 10,
        maxLedgerEventCount: Int = 10,
        maxIdentifierBytes: Int = 256,
        maxObjectBytes: Int = 1_024,
        maxCumulativeObjectBytes: Int = 8_192,
        maxEventBodyEncodedBytes: Int = 1_024
    ) -> SyncBundleLimits {
        SyncBundleLimits(
            maxEncodedBytes: maxEncodedBytes,
            maxObjectCount: maxObjectCount,
            maxLedgerEventCount: maxLedgerEventCount,
            maxMetadataEntryCount: 10,
            maxIdentifierBytes: maxIdentifierBytes,
            maxObjectBytes: maxObjectBytes,
            maxCumulativeObjectBytes: maxCumulativeObjectBytes,
            maxEventBodyEncodedBytes: maxEventBodyEncodedBytes
        )
    }

}

// swiftlint:enable file_length type_body_length
