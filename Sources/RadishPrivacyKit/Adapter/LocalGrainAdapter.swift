// SPDX-License-Identifier: Apache-2.0
// Part of RadishPrivacyKit — the open, auditable boundary of Radish.

import Crypto
import Foundation

// swiftlint:disable file_length

/// Local reference implementation of ``RadishGrainAdapter``. It is
/// self-contained and cross-platform (swift-crypto), so it runs in CI and lets
/// the product use the real sealed-object contract without a Grain runtime
/// dependency.
///
/// Envelope semantics are compatible with the Grain-backed implementation:
/// each object is sealed with AES-256-GCM where key‖nonce =
/// HKDF-SHA256(sync_secret, salt = random cap_id, info = label ‖ cid_link).
/// The CID is a versioned SHA-256 over the caller's canonical bytes.
public final class LocalGrainAdapter: RadishGrainAdapter, @unchecked Sendable {

    private struct SealedObject {
        let capID: CapID
        let cidLink: PayloadCID
        let combined: Data  // AES-GCM: nonce ‖ ciphertext ‖ tag
    }

    private struct LedgerEvent: Codable {
        let seq: UInt64
        let type: String
        let bodyB64: String
        let supersedes: String?
        let payloadCIDLink: String?

        var syncIdentity: LedgerEventIdentity {
            LedgerEventIdentity(
                seq: seq,
                type: type,
                bodyB64: bodyB64,
                supersedes: supersedes,
                payloadCIDLink: payloadCIDLink
            )
        }
    }

    private struct LedgerEventIdentity: Hashable {
        let seq: UInt64
        let type: String
        let bodyB64: String
        let supersedes: String?
        let payloadCIDLink: String?
    }

    private let lock = NSLock()
    private let syncSecret: SymmetricKey
    private let bundleLimits: SyncBundleLimits
    private var objects: [String: SealedObject] = [:]
    private var ledger: [LedgerEvent] = []
    private var voided: Set<String> = []
    /// capIDs deleted on this device. Kept so a merge can't resurrect a record
    /// the user removed — a delete wins over a stale copy on the other phone.
    private var tombstones: Set<String> = []
    private var nextSeq: UInt64 = 0

    /// - Parameter syncSecret: 32-byte household secret. Defaults to a fresh
    ///   random secret for an unpaired local store; pairing supplies the shared
    ///   household secret.
    public init(
        syncSecret: SymmetricKey = SymmetricKey(size: .bits256),
        bundleLimits: SyncBundleLimits = .default
    ) {
        self.syncSecret = syncSecret
        self.bundleLimits = bundleLimits
    }

    /// Convenience for the app, which carries the household secret as raw bytes
    /// (e.g. from a pairing code) without importing swift-crypto directly.
    public convenience init(
        syncSecretData: Data,
        bundleLimits: SyncBundleLimits = .default
    ) {
        self.init(
            syncSecret: SymmetricKey(data: syncSecretData),
            bundleLimits: bundleLimits
        )
    }

    // MARK: - Objects

    public func putPrivateObject(canonicalBytes: Data) throws -> StoredObjectRef {
        let maximumPlaintextBytes = max(0, bundleLimits.maxObjectBytes - Self.sealedObjectOverheadBytes)
        guard canonicalBytes.count <= maximumPlaintextBytes else {
            throw SyncBundleError.bundleResourceLimitExceeded(.objectBytes)
        }
        let cid = RadishCID.derive(canonicalBytes)
        let capID = Self.randomCapID()
        let (key, nonce) = try sealingMaterial(capID: capID, cidLink: cid)
        let box = try AES.GCM.seal(
            canonicalBytes, using: key, nonce: nonce,
            authenticating: Self.aad(capID: capID, cidLink: cid)
        )
        guard let combined = box.combined else { throw AdapterError.decryptionFailed }
        guard combined.count <= bundleLimits.maxObjectBytes else {
            throw SyncBundleError.bundleResourceLimitExceeded(.objectBytes)
        }

        lock.lock()
        defer { lock.unlock() }
        guard objects[capID.value] == nil else {
            throw SyncBundleError.capabilityCollision
        }
        guard objects.count < bundleLimits.maxObjectCount else {
            throw SyncBundleError.bundleResourceLimitExceeded(.objects)
        }
        var candidateObjects = objects
        candidateObjects[capID.value] = SealedObject(capID: capID, cidLink: cid, combined: combined)
        _ = try validateState(
            objects: candidateObjects,
            ledger: ledger,
            voided: voided,
            nextSeq: nextSeq,
            tombstones: tombstones
        )
        objects = candidateObjects
        return StoredObjectRef(payloadCID: cid, capID: capID)
    }

    public func openPrivateObject(capID: CapID) throws -> Data {
        lock.lock()
        let stored = objects[capID.value]
        lock.unlock()
        guard let object = stored else { throw AdapterError.objectNotFound(capID) }
        return try open(object)
    }

    public func storedCapIDs() -> [CapID] {
        lock.lock()
        defer { lock.unlock() }
        return objects.keys.map { CapID($0) }
    }

    public func removePrivateObject(capID: CapID) throws {
        lock.lock()
        defer { lock.unlock() }
        let needsNewTombstone = !tombstones.contains(capID.value)
        if needsNewTombstone && tombstones.count >= bundleLimits.maxMetadataEntryCount {
            throw SyncBundleError.bundleResourceLimitExceeded(.metadataEntries)
        }
        var candidateObjects = objects
        candidateObjects.removeValue(forKey: capID.value)
        var candidateTombstones = tombstones
        candidateTombstones.insert(capID.value)
        _ = try validateState(
            objects: candidateObjects,
            ledger: ledger,
            voided: voided,
            nextSeq: nextSeq,
            tombstones: candidateTombstones
        )
        objects = candidateObjects
        tombstones = candidateTombstones
    }

    // MARK: - Ledger

    public func appendPrivateEvent(type: String, body: Data) throws -> EventRef {
        lock.lock()
        defer { lock.unlock() }
        return try appendLocked(type: type, body: body, supersedes: nil, payloadCIDLink: nil)
    }

    public func correct(oldEventRef: EventRef, newPayloadCID: PayloadCID) throws -> EventRef {
        lock.lock()
        defer { lock.unlock() }
        guard ledger.contains(where: { "seq:\($0.seq)" == oldEventRef.value }) else {
            throw AdapterError.unknownEvent(oldEventRef)
        }
        let needsNewVoidedEntry = !voided.contains(oldEventRef.value)
        if needsNewVoidedEntry && voided.count >= bundleLimits.maxMetadataEntryCount {
            throw SyncBundleError.bundleResourceLimitExceeded(.metadataEntries)
        }
        return try appendLocked(
            type: "Correction",
            body: Data(),
            supersedes: oldEventRef.value,
            payloadCIDLink: newPayloadCID.value,
            voiding: oldEventRef.value
        )
    }

    /// Non-voided events in append order — the product's view of the ledger.
    public func activeEvents() -> [EventRef] {
        lock.lock()
        defer { lock.unlock() }
        return
            ledger
            .map { EventRef("seq:\($0.seq)") }
            .filter { !voided.contains($0.value) }
    }

    private func appendLocked(
        type: String,
        body: Data,
        supersedes: String?,
        payloadCIDLink: String?,
        voiding eventRefToVoid: String? = nil
    ) throws -> EventRef {
        try validateAppendResources(
            type: type,
            body: body,
            supersedes: supersedes,
            payloadCIDLink: payloadCIDLink
        )
        let encodedBody = body.base64EncodedString()
        let seq = nextSeq
        let candidateNextSeq = nextSeq + 1
        var candidateLedger = ledger
        candidateLedger.append(
            LedgerEvent(
                seq: seq,
                type: type,
                bodyB64: encodedBody,
                supersedes: supersedes,
                payloadCIDLink: payloadCIDLink
            )
        )
        var candidateVoided = voided
        if let eventRefToVoid {
            candidateVoided.insert(eventRefToVoid)
        }
        _ = try validateState(
            objects: objects,
            ledger: candidateLedger,
            voided: candidateVoided,
            nextSeq: candidateNextSeq,
            tombstones: tombstones
        )
        ledger = candidateLedger
        voided = candidateVoided
        nextSeq = candidateNextSeq
        return EventRef("seq:\(seq)")
    }

    private func ensureAppendCapacity() throws {
        guard nextSeq < UInt64.max - 1 else {
            throw AdapterError.sequenceExhausted
        }
    }

    private func validateAppendResources(
        type: String,
        body: Data,
        supersedes: String?,
        payloadCIDLink: String?
    ) throws {
        guard ledger.count < bundleLimits.maxLedgerEventCount else {
            throw SyncBundleError.bundleResourceLimitExceeded(.ledgerEvents)
        }
        let identifiers = [type, supersedes, payloadCIDLink].compactMap { $0 }
        guard identifiers.allSatisfy({ $0.utf8.count <= bundleLimits.maxIdentifierBytes }) else {
            throw SyncBundleError.bundleResourceLimitExceeded(.identifierBytes)
        }
        guard body.base64EncodedString().utf8.count <= bundleLimits.maxEventBodyEncodedBytes else {
            throw SyncBundleError.bundleResourceLimitExceeded(.eventBodyBytes)
        }
        try ensureAppendCapacity()
    }
}

// MARK: - Sync bundle serialization

extension LocalGrainAdapter {
    private struct BundleObject: Codable {
        let capID: String
        let cidLink: String
        let combinedB64: String
    }

    private struct BundlePayload: Codable {
        let objects: [BundleObject]
        let ledger: [LedgerEvent]
        let voided: [String]
        let nextSeq: UInt64
        let tombstones: [String]
    }

    private struct AuthenticatedBundle: Codable {
        let version: Int
        let objects: [BundleObject]
        let ledger: [LedgerEvent]
        let voided: [String]
        let nextSeq: UInt64
        let tombstones: [String]
        let authenticationTagB64: String

        var payload: BundlePayload {
            BundlePayload(
                objects: objects,
                ledger: ledger,
                voided: voided,
                nextSeq: nextSeq,
                tombstones: tombstones
            )
        }
    }

    private struct LegacyBundle: Codable {
        let objects: [BundleObject]
        let ledger: [LedgerEvent]
        let voided: [String]
        let nextSeq: UInt64
        let tombstones: [String]?

        var payload: BundlePayload {
            BundlePayload(
                objects: objects,
                ledger: ledger,
                voided: voided,
                nextSeq: nextSeq,
                tombstones: tombstones ?? []
            )
        }
    }

    private struct StagedBundle {
        let objects: [String: SealedObject]
        let ledger: [LedgerEvent]
        let voided: Set<String>
        let nextSeq: UInt64
        let tombstones: Set<String>
    }

    public func exportSyncBundle() throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        return try validateState(
            objects: objects,
            ledger: ledger,
            voided: voided,
            nextSeq: nextSeq,
            tombstones: tombstones
        )
    }

    public func replaceSyncBundle(_ data: Data) throws {
        try replace(with: stageAuthenticatedBundle(data))
    }

    public func migrateLegacySyncBundle(_ data: Data) throws -> Data {
        // Legacy manifests have no authentication tag. Only the sealed objects
        // can authenticate themselves, so destructive or sequencing metadata
        // must never be promoted into a newly authenticated bundle.
        let stagedObjects = try stageLegacyObjects(data)
        try replace(
            with: StagedBundle(
                objects: stagedObjects,
                ledger: [],
                voided: [],
                nextSeq: 0,
                tombstones: []
            ))
        return try exportSyncBundle()
    }

    public func importSyncBundle(_ data: Data) throws {
        // Decode, base64-check, authenticate, decrypt, and CID-check every
        // incoming object before taking the lock. No malformed bundle can
        // partially apply tombstones or overwrite a healthy capability.
        try merge(stageAuthenticatedBundle(data), honorsTombstones: true)
    }

    public func importLegacySyncBundle(_ data: Data) throws {
        // Older bundle manifests were not authenticated. They remain useful
        // for rolling upgrades, but are intentionally add-only: accepting an
        // unauthenticated tombstone would let damaged metadata delete a healthy
        // local receipt. The next durable save always exports authenticated v2.
        let stagedObjects = try stageLegacyObjects(data)
        lock.lock()
        defer { lock.unlock() }
        var mergedObjects = objects
        for (capID, object) in stagedObjects where !tombstones.contains(capID) {
            mergedObjects[capID] = object
        }
        _ = try validateState(
            objects: mergedObjects,
            ledger: ledger,
            voided: voided,
            nextSeq: nextSeq,
            tombstones: tombstones
        )
        objects = mergedObjects
    }

    private func replace(with staged: StagedBundle) throws {
        let replacementObjects = staged.objects.filter { !staged.tombstones.contains($0.key) }
        _ = try validateState(
            objects: replacementObjects,
            ledger: staged.ledger,
            voided: staged.voided,
            nextSeq: staged.nextSeq,
            tombstones: staged.tombstones
        )
        lock.lock()
        defer { lock.unlock() }
        objects = replacementObjects
        ledger = staged.ledger
        voided = staged.voided
        nextSeq = staged.nextSeq
        tombstones = staged.tombstones
    }

    private func merge(_ staged: StagedBundle, honorsTombstones: Bool) throws {
        lock.lock()
        defer { lock.unlock() }
        var mergedObjects = objects
        var mergedTombstones = tombstones
        if honorsTombstones {
            mergedTombstones.formUnion(staged.tombstones)
        }
        for capID in mergedTombstones {
            mergedObjects.removeValue(forKey: capID)
        }
        for (capID, object) in staged.objects where !mergedTombstones.contains(capID) {
            mergedObjects[capID] = object
        }

        var mergedLedger = ledger
        var seenLedgerEvents = Set(mergedLedger.map(\.syncIdentity))
        for event in staged.ledger where seenLedgerEvents.insert(event.syncIdentity).inserted {
            mergedLedger.append(event)
        }

        var mergedVoided = voided
        mergedVoided.formUnion(staged.voided)
        guard mergedLedger.count <= bundleLimits.maxLedgerEventCount else {
            throw SyncBundleError.bundleResourceLimitExceeded(.ledgerEvents)
        }
        guard mergedVoided.count <= bundleLimits.maxMetadataEntryCount,
            mergedTombstones.count <= bundleLimits.maxMetadataEntryCount
        else {
            throw SyncBundleError.bundleResourceLimitExceeded(.metadataEntries)
        }
        let mergedNextSeq = max(nextSeq, staged.nextSeq)
        _ = try validateState(
            objects: mergedObjects,
            ledger: mergedLedger,
            voided: mergedVoided,
            nextSeq: mergedNextSeq,
            tombstones: mergedTombstones
        )

        objects = mergedObjects
        ledger = mergedLedger
        voided = mergedVoided
        nextSeq = mergedNextSeq
        tombstones = mergedTombstones
    }

    private func validateState(
        objects: [String: SealedObject],
        ledger: [LedgerEvent],
        voided: Set<String>,
        nextSeq: UInt64,
        tombstones: Set<String>
    ) throws -> Data {
        try validateObjectState(objects)
        let bundleObjects = objects.values.map {
            BundleObject(
                capID: $0.capID.value,
                cidLink: $0.cidLink.value,
                combinedB64: $0.combined.base64EncodedString()
            )
        }.sorted { $0.capID < $1.capID }
        let payload = BundlePayload(
            objects: bundleObjects,
            ledger: ledger,
            voided: voided.sorted(),
            nextSeq: nextSeq,
            tombstones: tombstones.sorted()
        )
        try validatePayloadResources(payload)
        let payloadData = try Self.canonicalEncoder().encode(payload)
        let bundle = AuthenticatedBundle(
            version: Self.bundleFormatVersion,
            objects: payload.objects,
            ledger: payload.ledger,
            voided: payload.voided,
            nextSeq: payload.nextSeq,
            tombstones: payload.tombstones,
            authenticationTagB64: authenticationTag(for: payloadData).base64EncodedString()
        )
        let encodedBundle = try Self.canonicalEncoder().encode(bundle)
        try validateEncodedBundleSize(encodedBundle)
        return encodedBundle
    }

    // MARK: - Crypto helpers

    private func sealingMaterial(capID: CapID, cidLink: PayloadCID) throws -> (SymmetricKey, AES.GCM.Nonce) {
        let salt = Data(capID.value.utf8)
        let info = Data("radish/encrypted-object/v2".utf8) + Data(cidLink.value.utf8)
        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: syncSecret,
            salt: salt,
            info: info,
            outputByteCount: 44  // 32-byte key ‖ 12-byte nonce
        )
        let raw = derived.withUnsafeBytes { Data($0) }
        let key = SymmetricKey(data: raw.prefix(32))
        let nonce = try AES.GCM.Nonce(data: raw.suffix(12))
        return (key, nonce)
    }

    private func open(_ object: SealedObject) throws -> Data {
        let (key, _) = try sealingMaterial(capID: object.capID, cidLink: object.cidLink)
        let plaintext: Data
        do {
            let box = try AES.GCM.SealedBox(combined: object.combined)
            plaintext = try AES.GCM.open(
                box,
                using: key,
                authenticating: Self.aad(capID: object.capID, cidLink: object.cidLink)
            )
        } catch {
            throw AdapterError.decryptionFailed
        }
        guard RadishCID.derive(plaintext) == object.cidLink else {
            throw AdapterError.integrityCheckFailed(object.capID)
        }
        return plaintext
    }

    private func stageAuthenticatedBundle(_ data: Data) throws -> StagedBundle {
        try stage(decodedAuthenticatedPayload(from: data))
    }

    private func stageLegacyObjects(_ data: Data) throws -> [String: SealedObject] {
        try stageObjects(decodedLegacyPayload(from: data).objects)
    }

    private func decodedLegacyPayload(from data: Data) throws -> BundlePayload {
        try validateEncodedBundleSize(data)
        let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        let containsAuthenticationMetadata = json?["version"] != nil || json?["authenticationTagB64"] != nil
        if containsAuthenticationMetadata {
            throw AdapterError.bundleAuthenticationFailed
        }
        let decoder = JSONDecoder()
        let payload: BundlePayload
        do {
            payload = try decoder.decode(LegacyBundle.self, from: data).payload
        } catch {
            throw AdapterError.malformedBundle
        }
        try validatePayloadResources(payload)
        return payload
    }

    private func stage(_ bundle: BundlePayload) throws -> StagedBundle {
        try validatePayloadResources(bundle)
        let stagedObjects = try stageObjects(bundle.objects)
        if bundle.ledger.isEmpty {
            guard bundle.nextSeq == 0 else { throw AdapterError.malformedBundle }
        } else if let maxSequence = bundle.ledger.map(\.seq).max() {
            guard maxSequence < UInt64.max,
                bundle.nextSeq == maxSequence + 1
            else {
                throw AdapterError.malformedBundle
            }
        } else {
            throw AdapterError.malformedBundle
        }

        return StagedBundle(
            objects: stagedObjects,
            ledger: bundle.ledger,
            voided: Set(bundle.voided),
            nextSeq: bundle.nextSeq,
            tombstones: Set(bundle.tombstones)
        )
    }

    private func stageObjects(_ bundleObjects: [BundleObject]) throws -> [String: SealedObject] {
        var stagedObjects: [String: SealedObject] = [:]
        var cumulativeObjectBytes = 0
        for object in bundleObjects {
            guard object.capID.utf8.count <= bundleLimits.maxIdentifierBytes,
                object.cidLink.utf8.count <= bundleLimits.maxIdentifierBytes
            else {
                throw SyncBundleError.bundleResourceLimitExceeded(.identifierBytes)
            }
            guard
                object.combinedB64.utf8.count
                    <= Self.maximumBase64Length(
                        forDecodedByteCount: bundleLimits.maxObjectBytes
                    )
            else {
                throw SyncBundleError.bundleResourceLimitExceeded(.objectBytes)
            }
            guard stagedObjects[object.capID] == nil,
                let combined = Data(base64Encoded: object.combinedB64)
            else {
                throw AdapterError.malformedBundle
            }
            guard combined.count <= bundleLimits.maxObjectBytes else {
                throw SyncBundleError.bundleResourceLimitExceeded(.objectBytes)
            }
            let (newTotal, overflow) = cumulativeObjectBytes.addingReportingOverflow(combined.count)
            guard !overflow, newTotal <= bundleLimits.maxCumulativeObjectBytes else {
                throw SyncBundleError.bundleResourceLimitExceeded(.cumulativeObjectBytes)
            }
            cumulativeObjectBytes = newTotal
            let sealed = SealedObject(
                capID: CapID(object.capID),
                cidLink: PayloadCID(object.cidLink),
                combined: combined
            )
            _ = try open(sealed)
            stagedObjects[object.capID] = sealed
        }
        return stagedObjects
    }

    private func decodedAuthenticatedPayload(from data: Data) throws -> BundlePayload {
        try validateEncodedBundleSize(data)
        let decoder = JSONDecoder()
        let bundle: AuthenticatedBundle
        do {
            bundle = try decoder.decode(AuthenticatedBundle.self, from: data)
        } catch {
            throw AdapterError.bundleAuthenticationFailed
        }
        guard bundle.version == Self.bundleFormatVersion,
            bundle.authenticationTagB64.utf8.count == 44,
            let receivedTag = Data(base64Encoded: bundle.authenticationTagB64),
            receivedTag.count == SHA256.Digest.byteCount
        else {
            throw AdapterError.bundleAuthenticationFailed
        }
        let payload = bundle.payload
        try validatePayloadResources(payload)
        let payloadData = try Self.canonicalEncoder().encode(payload)
        guard
            HMAC<SHA256>.isValidAuthenticationCode(
                receivedTag,
                authenticating: payloadData,
                using: bundleAuthenticationKey()
            )
        else {
            throw AdapterError.bundleAuthenticationFailed
        }
        return payload
    }

    private func validateEncodedBundleSize(_ data: Data) throws {
        guard data.count <= bundleLimits.maxEncodedBytes else {
            throw SyncBundleError.bundleResourceLimitExceeded(.encodedBytes)
        }
    }

    private func validatePayloadResources(_ payload: BundlePayload) throws {
        guard payload.objects.count <= bundleLimits.maxObjectCount else {
            throw SyncBundleError.bundleResourceLimitExceeded(.objects)
        }
        guard payload.ledger.count <= bundleLimits.maxLedgerEventCount else {
            throw SyncBundleError.bundleResourceLimitExceeded(.ledgerEvents)
        }
        guard payload.voided.count <= bundleLimits.maxMetadataEntryCount,
            payload.tombstones.count <= bundleLimits.maxMetadataEntryCount
        else {
            throw SyncBundleError.bundleResourceLimitExceeded(.metadataEntries)
        }

        for value in payload.voided + payload.tombstones {
            guard value.utf8.count <= bundleLimits.maxIdentifierBytes else {
                throw SyncBundleError.bundleResourceLimitExceeded(.identifierBytes)
            }
        }
        for event in payload.ledger {
            let identifiers = [event.type, event.supersedes, event.payloadCIDLink].compactMap { $0 }
            guard identifiers.allSatisfy({ $0.utf8.count <= bundleLimits.maxIdentifierBytes }) else {
                throw SyncBundleError.bundleResourceLimitExceeded(.identifierBytes)
            }
            guard event.bodyB64.utf8.count <= bundleLimits.maxEventBodyEncodedBytes else {
                throw SyncBundleError.bundleResourceLimitExceeded(.eventBodyBytes)
            }
        }
    }

    private func validateObjectState(_ candidate: [String: SealedObject]) throws {
        guard candidate.count <= bundleLimits.maxObjectCount else {
            throw SyncBundleError.bundleResourceLimitExceeded(.objects)
        }
        var totalBytes = 0
        for object in candidate.values {
            guard object.combined.count <= bundleLimits.maxObjectBytes else {
                throw SyncBundleError.bundleResourceLimitExceeded(.objectBytes)
            }
            let (newTotal, overflow) = totalBytes.addingReportingOverflow(object.combined.count)
            guard !overflow, newTotal <= bundleLimits.maxCumulativeObjectBytes else {
                throw SyncBundleError.bundleResourceLimitExceeded(.cumulativeObjectBytes)
            }
            totalBytes = newTotal
        }
    }

    private static func maximumBase64Length(forDecodedByteCount byteCount: Int) -> Int {
        let (groups, overflow) = byteCount.addingReportingOverflow(2)
        guard !overflow else { return Int.max }
        let (encodedLength, multiplicationOverflow) = (groups / 3).multipliedReportingOverflow(by: 4)
        return multiplicationOverflow ? Int.max : encodedLength
    }

    private func authenticationTag(for payload: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: payload, using: bundleAuthenticationKey()))
    }

    private func bundleAuthenticationKey() -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: syncSecret,
            salt: Data("radish/sync-bundle/salt/v2".utf8),
            info: Data("radish/sync-bundle/auth/v2".utf8),
            outputByteCount: 32
        )
    }

    private static func canonicalEncoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }

    private static let bundleFormatVersion = 2
    private static let sealedObjectOverheadBytes = 28

    /// Additional authenticated data binding a sealed blob to its capability and
    /// content id, so a ciphertext can't be relabeled or moved to another slot
    /// without AEAD verification failing (borrowed from Grain INV-E2E-002).
    private static func aad(capID: CapID, cidLink: PayloadCID) -> Data {
        Data(capID.value.utf8) + Data(cidLink.value.utf8)
    }

    static func randomCapID() -> CapID {
        let raw = SymmetricKey(size: .bits128).withUnsafeBytes { Data($0) }
        return CapID("cap-" + raw.map { String(format: "%02x", $0) }.joined())
    }
}

public extension LocalGrainAdapter {
    func pairDevice() throws -> PairingOutcome {
        .unsupportedSingleDevice
    }
}

// swiftlint:enable file_length
