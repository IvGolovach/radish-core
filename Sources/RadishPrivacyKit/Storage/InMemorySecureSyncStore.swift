// SPDX-License-Identifier: Apache-2.0
// Part of RadishPrivacyKit — the open, auditable boundary of Radish.

import Crypto
import Foundation

// swiftlint:disable file_length

/// Failures specific to the concrete local encrypted-store implementation.
/// The protocol-level ``SecureSyncStoreError`` remains limited to errors shared by
/// every ``SecureSyncStore`` implementation.
public enum InMemorySecureSyncStoreError: Error, Equatable, Sendable {
    /// Household keys are fixed-width protocol material. Accepting a shorter
    /// or longer value would silently create a different household boundary.
    case invalidSyncSecretLength(actualBytes: Int)
    /// The outer bundle was authentic, but a protected ledger body did not
    /// authenticate under its event id and metadata.
    case eventBodyAuthenticationFailed(EventRef)
    /// The same stable event id was presented with different authenticated
    /// bytes. The merge is rejected atomically instead of choosing a winner.
    case eventIdentityCollision(EventRef)
}

/// In-memory reference implementation of ``SecureSyncStore``. It is
/// self-contained and cross-platform (swift-crypto), so it runs in CI and lets
/// integrations use the sealed-object contract without a runtime dependency.
///
/// In this local envelope, each object is sealed with AES-256-GCM where key‖nonce =
/// HKDF-SHA256(sync_secret, salt = random cap_id, info = label ‖ cid_link).
/// The CID is a versioned SHA-256 over the caller's canonical bytes.
///
/// Ledger event bodies use a separate AES-256-GCM envelope with random event
/// identities. The outer v2 sequence, type, supersedes, and payload-CID fields
/// remain authenticated but visible for rolling compatibility. Authenticated
/// plaintext v2 bodies are migrated deterministically; the byte prefix
/// `radish-ledger-v1` is therefore reserved as the protected-envelope marker.
public final class InMemorySecureSyncStore: SecureSyncStore, @unchecked Sendable {

    private struct SealedObject {
        let capID: CapID
        let cidLink: PayloadCID
        let combined: Data  // AES-GCM: nonce ‖ ciphertext ‖ tag
    }

    /// The v2 outer event shape intentionally stays unchanged so an older
    /// Radish build can authenticate and preserve events written by this one.
    private struct LedgerEvent: Codable, Equatable {
        let seq: UInt64
        let type: String
        let bodyB64: String
        let supersedes: String?
        let payloadCIDLink: String?
    }

    private enum LedgerOrigin: String, Codable {
        case native
        case legacyV2 = "legacy-v2"

        var wireByte: UInt8 {
            switch self {
            case .native: 0
            case .legacyV2: 1
            }
        }

        init?(wireByte: UInt8) {
            switch wireByte {
            case 0: self = .native
            case 1: self = .legacyV2
            default: return nil
            }
        }
    }

    private struct LedgerEventAAD: Codable {
        let kind: String
        let version: Int
        let eventID: String
        let origin: LedgerOrigin
        let seq: UInt64
        let type: String
        let supersedes: String?
        let payloadCIDLink: String?
    }

    private struct LedgerEventDescriptor {
        let eventID: String
        let origin: LedgerOrigin
        let seq: UInt64
        let type: String
        let supersedes: String?
        let payloadCIDLink: String?
    }

    private struct LedgerEventSealingMaterial {
        let key: SymmetricKey
        let nonce: AES.GCM.Nonce
        let nonceData: Data
    }

    private struct StoredLedgerEvent {
        let eventID: String
        let origin: LedgerOrigin
        let wire: LedgerEvent

        var ref: EventRef { EventRef(InMemorySecureSyncStore.eventRefPrefix + eventID) }
    }

    private let lock = NSLock()
    private let syncSecret: SymmetricKey
    private let bundleLimits: SyncBundleLimits
    private var objects: [String: SealedObject] = [:]
    private var ledger: [StoredLedgerEvent] = []
    private var voided: Set<String> = []
    /// capIDs deleted on this device. Kept so a merge can't resurrect a record
    /// the user removed — a delete wins over a stale copy on the other phone.
    private var tombstones: Set<String> = []
    private var nextSeq: UInt64 = 0

    /// Creates an unpaired local store with a fresh 256-bit household secret.
    public init(bundleLimits: SyncBundleLimits = .default) {
        self.syncSecret = SymmetricKey(size: .bits256)
        self.bundleLimits = bundleLimits
    }

    /// Creates a paired store. Household secrets are protocol material and
    /// must be exactly 32 bytes; invalid input is rejected before any state is
    /// created.
    public init(
        syncSecret: SymmetricKey,
        bundleLimits: SyncBundleLimits = .default
    ) throws {
        guard syncSecret.bitCount == Self.syncSecretByteCount * 8 else {
            throw InMemorySecureSyncStoreError.invalidSyncSecretLength(
                actualBytes: syncSecret.bitCount / 8
            )
        }
        self.syncSecret = syncSecret
        self.bundleLimits = bundleLimits
    }

    /// Convenience for the app, which carries the household secret as raw bytes
    /// (e.g. from a pairing code) without importing swift-crypto directly.
    public convenience init(
        syncSecretData: Data,
        bundleLimits: SyncBundleLimits = .default
    ) throws {
        guard syncSecretData.count == Self.syncSecretByteCount else {
            throw InMemorySecureSyncStoreError.invalidSyncSecretLength(
                actualBytes: syncSecretData.count
            )
        }
        try self.init(
            syncSecret: SymmetricKey(data: syncSecretData),
            bundleLimits: bundleLimits
        )
    }

    // MARK: - Objects

    public func putPrivateObject(canonicalBytes: Data) throws -> StoredObjectRef {
        let maximumPlaintextBytes =
            bundleLimits.maxObjectBytes >= Self.sealedObjectOverheadBytes
            ? bundleLimits.maxObjectBytes - Self.sealedObjectOverheadBytes : 0
        guard canonicalBytes.count <= maximumPlaintextBytes else {
            throw SyncBundleError.bundleResourceLimitExceeded(.objectBytes)
        }
        let cid = RadishCID.derive(canonicalBytes)
        let capID = Self.randomCapID()
        guard
            [capID.value, cid.value].allSatisfy({
                $0.utf8.count <= bundleLimits.maxIdentifierBytes
            })
        else {
            throw SyncBundleError.bundleResourceLimitExceeded(.identifierBytes)
        }
        let (key, nonce) = try sealingMaterial(capID: capID, cidLink: cid)
        let box = try AES.GCM.seal(
            canonicalBytes, using: key, nonce: nonce,
            authenticating: Self.aad(capID: capID, cidLink: cid)
        )
        guard let combined = box.combined else { throw SecureSyncStoreError.decryptionFailed }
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
        guard let object = stored else { throw SecureSyncStoreError.objectNotFound(capID) }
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
        let resolvedOldEvent: StoredLedgerEvent
        if let exactMatch = ledger.first(where: { $0.ref == oldEventRef }) {
            resolvedOldEvent = exactMatch
        } else if let sequence = Self.legacySequence(from: oldEventRef.value) {
            let matches = ledger.filter {
                $0.origin == .legacyV2 && $0.wire.seq == sequence
            }
            guard matches.count == 1, let match = matches.first else {
                throw SecureSyncStoreError.unknownEvent(oldEventRef)
            }
            resolvedOldEvent = match
        } else {
            throw SecureSyncStoreError.unknownEvent(oldEventRef)
        }
        guard !Self.isVoided(resolvedOldEvent, in: voided) else {
            throw SecureSyncStoreError.unknownEvent(oldEventRef)
        }
        guard objects.values.contains(where: { $0.cidLink == newPayloadCID }) else {
            throw SecureSyncStoreError.replacementObjectNotFound(newPayloadCID)
        }
        let resolvedOldEventRef = resolvedOldEvent.ref
        let needsNewVoidedEntry = !voided.contains(resolvedOldEventRef.value)
        if needsNewVoidedEntry && voided.count >= bundleLimits.maxMetadataEntryCount {
            throw SyncBundleError.bundleResourceLimitExceeded(.metadataEntries)
        }
        return try appendLocked(
            type: "Correction",
            body: Data(),
            supersedes: resolvedOldEventRef.value,
            payloadCIDLink: newPayloadCID.value,
            voiding: resolvedOldEventRef.value
        )
    }

    /// Non-voided events in deterministic `(sequence, event id)` order.
    public func activeEvents() -> [EventRef] {
        lock.lock()
        defer { lock.unlock() }
        let effectiveVoided = Self.resolvingCorrectionConflicts(in: ledger, preserving: voided)
        return
            ledger
            .filter { !Self.isVoided($0, in: effectiveVoided) }
            .map(\.ref)
    }
}

private extension InMemorySecureSyncStore {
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
        let seq = nextSeq
        let (candidateNextSeq, overflow) = nextSeq.addingReportingOverflow(1)
        guard !overflow else { throw SecureSyncStoreError.sequenceExhausted }
        let eventID = Self.randomEventID()
        let event = try protectLedgerEvent(
            descriptor: LedgerEventDescriptor(
                eventID: eventID,
                origin: .native,
                seq: seq,
                type: type,
                supersedes: supersedes,
                payloadCIDLink: payloadCIDLink
            ),
            body: body
        )
        var candidateLedger = ledger
        guard !candidateLedger.contains(where: { $0.eventID == eventID }) else {
            throw InMemorySecureSyncStoreError.eventIdentityCollision(event.ref)
        }
        candidateLedger.append(event)
        candidateLedger = Self.sortedLedger(candidateLedger)
        var candidateVoided = voided
        if let eventRefToVoid {
            candidateVoided.insert(eventRefToVoid)
        }
        candidateVoided = Self.resolvingCorrectionConflicts(
            in: candidateLedger,
            preserving: candidateVoided
        )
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
        return event.ref
    }

    private func ensureAppendCapacity() throws {
        guard nextSeq < UInt64.max - 1 else {
            throw SecureSyncStoreError.sequenceExhausted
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

extension InMemorySecureSyncStore {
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
        let ledger: [StoredLedgerEvent]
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
        return try installLegacyMigration(
            StagedBundle(
                objects: stagedObjects,
                ledger: [],
                voided: [],
                nextSeq: 0,
                tombstones: []
            )
        )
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
            if let existing = mergedObjects[capID] {
                guard existing.cidLink == object.cidLink,
                    existing.combined == object.combined
                else {
                    throw SyncBundleError.capabilityCollision
                }
            } else {
                mergedObjects[capID] = object
            }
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

    private func installLegacyMigration(_ staged: StagedBundle) throws -> Data {
        let replacementObjects = staged.objects.filter { !staged.tombstones.contains($0.key) }
        let authenticatedBundle = try validateState(
            objects: replacementObjects,
            ledger: staged.ledger,
            voided: staged.voided,
            nextSeq: staged.nextSeq,
            tombstones: staged.tombstones
        )

        lock.lock()
        defer { lock.unlock() }
        guard objects.isEmpty,
            ledger.isEmpty,
            voided.isEmpty,
            nextSeq == 0,
            tombstones.isEmpty
        else {
            throw SecureSyncStoreError.legacyMigrationRequiresEmptyStore
        }
        objects = replacementObjects
        ledger = staged.ledger
        voided = staged.voided
        nextSeq = staged.nextSeq
        tombstones = staged.tombstones
        return authenticatedBundle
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
            if let existing = mergedObjects[capID] {
                guard existing.cidLink == object.cidLink,
                    existing.combined == object.combined
                else {
                    throw SyncBundleError.capabilityCollision
                }
            } else {
                mergedObjects[capID] = object
            }
        }

        var mergedByEventID = try Self.ledgerIndexedByEventID(ledger)
        for event in staged.ledger {
            if let existing = mergedByEventID[event.eventID] {
                guard existing.wire == event.wire else {
                    throw InMemorySecureSyncStoreError.eventIdentityCollision(event.ref)
                }
            } else {
                mergedByEventID[event.eventID] = event
            }
        }
        let mergedLedger = Self.sortedLedger(Array(mergedByEventID.values))

        var mergedVoided = voided
        mergedVoided.formUnion(staged.voided)
        mergedVoided = Self.resolvingCorrectionConflicts(
            in: mergedLedger,
            preserving: mergedVoided
        )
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
        ledger: [StoredLedgerEvent],
        voided: Set<String>,
        nextSeq: UInt64,
        tombstones: Set<String>
    ) throws -> Data {
        try validateObjectState(objects)
        try validateCorrectionReplacementState(
            objects: objects,
            ledger: ledger,
            voided: voided
        )
        let bundleObjects = objects.values.map {
            BundleObject(
                capID: $0.capID.value,
                cidLink: $0.cidLink.value,
                combinedB64: $0.combined.base64EncodedString()
            )
        }.sorted { $0.capID < $1.capID }
        let canonicalLedger = Self.sortedLedger(ledger)
        let payload = BundlePayload(
            objects: bundleObjects,
            ledger: canonicalLedger.map(\.wire),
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
            throw SecureSyncStoreError.decryptionFailed
        }
        guard RadishCID.derive(plaintext) == object.cidLink else {
            throw SecureSyncStoreError.integrityCheckFailed(object.capID)
        }
        return plaintext
    }

    // MARK: - Protected ledger events

    private func protectLedgerEvent(
        descriptor: LedgerEventDescriptor,
        body: Data
    ) throws -> StoredLedgerEvent {
        guard Self.isValidEventID(descriptor.eventID) else { throw SecureSyncStoreError.malformedBundle }
        try validateLedgerFields(
            type: descriptor.type,
            bodyEncodedBytes: body.base64EncodedString().utf8.count,
            supersedes: descriptor.supersedes,
            payloadCIDLink: descriptor.payloadCIDLink,
            protected: false
        )
        let sealingMaterial = try ledgerEventSealingMaterial(eventID: descriptor.eventID)
        let box = try AES.GCM.seal(
            body,
            using: sealingMaterial.key,
            nonce: sealingMaterial.nonce,
            authenticating: try ledgerEventAAD(for: descriptor)
        )
        guard let combined = box.combined else { throw SecureSyncStoreError.decryptionFailed }
        guard let rawEventID = Self.rawEventID(from: descriptor.eventID) else {
            throw SecureSyncStoreError.malformedBundle
        }
        var envelopeData = Self.protectedLedgerEnvelopeMagic
        envelopeData.append(descriptor.origin.wireByte)
        envelopeData.append(rawEventID)
        envelopeData.append(combined)
        let wire = LedgerEvent(
            seq: descriptor.seq,
            type: descriptor.type,
            bodyB64: envelopeData.base64EncodedString(),
            supersedes: descriptor.supersedes,
            payloadCIDLink: descriptor.payloadCIDLink
        )
        try validateLedgerFields(
            type: descriptor.type,
            bodyEncodedBytes: wire.bodyB64.utf8.count,
            supersedes: descriptor.supersedes,
            payloadCIDLink: descriptor.payloadCIDLink,
            protected: true
        )
        return StoredLedgerEvent(
            eventID: descriptor.eventID,
            origin: descriptor.origin,
            wire: wire
        )
    }

    private func stageLedgerEvent(_ wire: LedgerEvent) throws -> StoredLedgerEvent {
        guard let decodedBody = Data(base64Encoded: wire.bodyB64) else {
            throw SecureSyncStoreError.malformedBundle
        }
        if decodedBody.starts(with: Self.protectedLedgerEnvelopeMagic) {
            return try openProtectedLedgerEvent(wire)
        }

        // Authenticated v2 bundles written by earlier builds carried event
        // fields in clear text. Map the complete old event to a stable secret
        // id, then deterministically seal it. Independent devices therefore
        // produce the same migrated bytes and do not amplify the ledger.
        try validateLedgerFields(
            type: wire.type,
            bodyEncodedBytes: wire.bodyB64.utf8.count,
            supersedes: wire.supersedes,
            payloadCIDLink: wire.payloadCIDLink,
            protected: false
        )
        return try protectLedgerEvent(
            descriptor: LedgerEventDescriptor(
                eventID: try legacyEventID(for: wire),
                origin: .legacyV2,
                seq: wire.seq,
                type: wire.type,
                supersedes: wire.supersedes,
                payloadCIDLink: wire.payloadCIDLink
            ),
            body: decodedBody
        )
    }

    private func openProtectedLedgerEvent(_ wire: LedgerEvent) throws -> StoredLedgerEvent {
        try validateLedgerFields(
            type: wire.type,
            bodyEncodedBytes: wire.bodyB64.utf8.count,
            supersedes: wire.supersedes,
            payloadCIDLink: wire.payloadCIDLink,
            protected: true
        )
        guard let envelopeData = Data(base64Encoded: wire.bodyB64) else {
            throw SecureSyncStoreError.malformedBundle
        }
        let headerByteCount = Self.protectedLedgerEnvelopeMagic.count + 1 + Self.eventIDByteCount
        guard envelopeData.count >= headerByteCount + Self.sealedObjectOverheadBytes,
            envelopeData.starts(with: Self.protectedLedgerEnvelopeMagic)
        else {
            throw SecureSyncStoreError.malformedBundle
        }

        let originIndex = envelopeData.index(
            envelopeData.startIndex,
            offsetBy: Self.protectedLedgerEnvelopeMagic.count
        )
        guard let origin = LedgerOrigin(wireByte: envelopeData[originIndex]) else {
            throw SecureSyncStoreError.malformedBundle
        }
        let eventIDStart = envelopeData.index(after: originIndex)
        let eventIDEnd = envelopeData.index(eventIDStart, offsetBy: Self.eventIDByteCount)
        let eventID = envelopeData[eventIDStart..<eventIDEnd]
            .map { String(format: "%02x", $0) }
            .joined()
        let combined = Data(envelopeData[eventIDEnd...])

        let eventRef = EventRef(Self.eventRefPrefix + eventID)
        let descriptor = LedgerEventDescriptor(
            eventID: eventID,
            origin: origin,
            seq: wire.seq,
            type: wire.type,
            supersedes: wire.supersedes,
            payloadCIDLink: wire.payloadCIDLink
        )
        let sealingMaterial = try ledgerEventSealingMaterial(eventID: eventID)
        let plaintext: Data
        do {
            let box = try AES.GCM.SealedBox(combined: combined)
            let receivedNonce = box.nonce.withUnsafeBytes { Data($0) }
            guard receivedNonce == sealingMaterial.nonceData else {
                throw InMemorySecureSyncStoreError.eventBodyAuthenticationFailed(eventRef)
            }
            plaintext = try AES.GCM.open(
                box,
                using: sealingMaterial.key,
                authenticating: try ledgerEventAAD(for: descriptor)
            )
        } catch let error as InMemorySecureSyncStoreError {
            throw error
        } catch {
            throw InMemorySecureSyncStoreError.eventBodyAuthenticationFailed(eventRef)
        }
        try validateDecryptedLedgerBodySize(plaintext)
        return StoredLedgerEvent(eventID: eventID, origin: origin, wire: wire)
    }

    private func validateDecryptedLedgerBodySize(_ plaintext: Data) throws {
        guard
            SyncBundleLimits.maximumBase64Length(forDecodedByteCount: plaintext.count)
                <= bundleLimits.maxEventBodyEncodedBytes
        else {
            throw SyncBundleError.bundleResourceLimitExceeded(.eventBodyBytes)
        }
    }

    private func validateLedgerFields(
        type: String,
        bodyEncodedBytes: Int,
        supersedes: String?,
        payloadCIDLink: String?,
        protected: Bool
    ) throws {
        let identifiers = [type, supersedes, payloadCIDLink].compactMap { $0 }
        guard identifiers.allSatisfy({ $0.utf8.count <= bundleLimits.maxIdentifierBytes }) else {
            throw SyncBundleError.bundleResourceLimitExceeded(.identifierBytes)
        }
        let maximumBodyBytes =
            protected
            ? Self.maximumProtectedEventBodyEncodedBytes(bundleLimits.maxEventBodyEncodedBytes)
            : bundleLimits.maxEventBodyEncodedBytes
        guard bodyEncodedBytes <= maximumBodyBytes else {
            throw SyncBundleError.bundleResourceLimitExceeded(.eventBodyBytes)
        }
    }

    private func legacyEventID(for wire: LedgerEvent) throws -> String {
        let canonical = try Self.canonicalEncoder().encode(wire)
        let digest = HMAC<SHA256>.authenticationCode(
            for: canonical,
            using: legacyEventIdentityKey()
        )
        return Data(digest).map { String(format: "%02x", $0) }.joined()
    }

    private func legacyEventIdentityKey() -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: syncSecret,
            salt: Data("radish/ledger/legacy-event-id/salt/v1".utf8),
            info: Data("radish/ledger/legacy-event-id/key/v1".utf8),
            outputByteCount: 32
        )
    }

    private func ledgerEventSealingMaterial(
        eventID: String
    ) throws -> LedgerEventSealingMaterial {
        let salt = Data(eventID.utf8)
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: syncSecret,
            salt: salt,
            info: Data("radish/ledger/event/key/v1".utf8),
            outputByteCount: 32
        )
        let nonceKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: syncSecret,
            salt: salt,
            info: Data("radish/ledger/event/nonce/v1".utf8),
            outputByteCount: 12
        )
        let nonceData = nonceKey.withUnsafeBytes { Data($0) }
        return LedgerEventSealingMaterial(
            key: key,
            nonce: try AES.GCM.Nonce(data: nonceData),
            nonceData: nonceData
        )
    }

    private func ledgerEventAAD(for descriptor: LedgerEventDescriptor) throws -> Data {
        try Self.canonicalEncoder().encode(
            LedgerEventAAD(
                kind: Self.protectedLedgerEnvelopeKind,
                version: Self.protectedLedgerEnvelopeVersion,
                eventID: descriptor.eventID,
                origin: descriptor.origin,
                seq: descriptor.seq,
                type: descriptor.type,
                supersedes: descriptor.supersedes,
                payloadCIDLink: descriptor.payloadCIDLink
            )
        )
    }

    private func stageAuthenticatedBundle(_ data: Data) throws -> StagedBundle {
        try stage(decodedAuthenticatedPayload(from: data))
    }

    private func stageLegacyObjects(_ data: Data) throws -> [String: SealedObject] {
        try stageObjects(decodedLegacyPayload(from: data).objects)
    }

    private func decodedLegacyPayload(from data: Data) throws -> BundlePayload {
        try validateEncodedBundleSize(data)
        let preflight: SyncBundleJSONPreflight.Result
        do {
            preflight = try preflightBundleJSON(data)
        } catch let error as SyncBundleError {
            throw error
        } catch {
            throw SecureSyncStoreError.malformedBundle
        }
        if preflight.containsAuthenticationMetadata {
            throw SecureSyncStoreError.bundleAuthenticationFailed
        }
        let decoder = JSONDecoder()
        let payload: BundlePayload
        do {
            payload = try decoder.decode(LegacyBundle.self, from: data).payload
        } catch {
            throw SecureSyncStoreError.malformedBundle
        }
        try validatePayloadResources(payload)
        return payload
    }

    private func stage(_ bundle: BundlePayload) throws -> StagedBundle {
        try validatePayloadResources(bundle)
        let stagedObjects = try stageObjects(bundle.objects)
        if bundle.ledger.isEmpty {
            guard bundle.nextSeq == 0 else { throw SecureSyncStoreError.malformedBundle }
        } else if let maxSequence = bundle.ledger.map(\.seq).max() {
            guard maxSequence < UInt64.max,
                bundle.nextSeq == maxSequence + 1
            else {
                throw SecureSyncStoreError.malformedBundle
            }
        } else {
            throw SecureSyncStoreError.malformedBundle
        }

        var stagedByEventID: [String: StoredLedgerEvent] = [:]
        for wireEvent in bundle.ledger {
            let event = try stageLedgerEvent(wireEvent)
            if let existing = stagedByEventID[event.eventID] {
                guard existing.wire == event.wire else {
                    throw InMemorySecureSyncStoreError.eventIdentityCollision(event.ref)
                }
            } else {
                stagedByEventID[event.eventID] = event
            }
        }
        let stagedLedger = Self.sortedLedger(Array(stagedByEventID.values))
        guard bundle.nextSeq <= UInt64(stagedLedger.count) else {
            throw SecureSyncStoreError.malformedBundle
        }
        let stagedVoided = Self.resolvingCorrectionConflicts(
            in: stagedLedger,
            preserving: Set(bundle.voided)
        )
        return StagedBundle(
            objects: stagedObjects,
            ledger: stagedLedger,
            voided: stagedVoided,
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
                    <= SyncBundleLimits.maximumBase64Length(
                        forDecodedByteCount: bundleLimits.maxObjectBytes
                    )
            else {
                throw SyncBundleError.bundleResourceLimitExceeded(.objectBytes)
            }
            guard stagedObjects[object.capID] == nil,
                let combined = Data(base64Encoded: object.combinedB64)
            else {
                throw SecureSyncStoreError.malformedBundle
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
        do {
            _ = try preflightBundleJSON(data)
        } catch let error as SyncBundleError {
            throw error
        } catch {
            throw SecureSyncStoreError.bundleAuthenticationFailed
        }
        let decoder = JSONDecoder()
        let bundle: AuthenticatedBundle
        do {
            bundle = try decoder.decode(AuthenticatedBundle.self, from: data)
        } catch {
            throw SecureSyncStoreError.bundleAuthenticationFailed
        }
        guard bundle.version == Self.bundleFormatVersion,
            bundle.authenticationTagB64.utf8.count == 44,
            let receivedTag = Data(base64Encoded: bundle.authenticationTagB64),
            receivedTag.count == SHA256.Digest.byteCount
        else {
            throw SecureSyncStoreError.bundleAuthenticationFailed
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
            throw SecureSyncStoreError.bundleAuthenticationFailed
        }
        return payload
    }

    private func preflightBundleJSON(_ data: Data) throws -> SyncBundleJSONPreflight.Result {
        try SyncBundleJSONPreflight.validate(
            data,
            limits: bundleLimits,
            maximumEventBodyEncodedBytes: Self.maximumProtectedEventBodyEncodedBytes(
                bundleLimits.maxEventBodyEncodedBytes
            )
        )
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

        for object in payload.objects {
            guard
                [object.capID, object.cidLink].allSatisfy({
                    $0.utf8.count <= bundleLimits.maxIdentifierBytes
                })
            else {
                throw SyncBundleError.bundleResourceLimitExceeded(.identifierBytes)
            }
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
            guard
                event.bodyB64.utf8.count
                    <= Self.maximumProtectedEventBodyEncodedBytes(
                        bundleLimits.maxEventBodyEncodedBytes
                    )
            else {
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

    private func validateCorrectionReplacementState(
        objects: [String: SealedObject],
        ledger: [StoredLedgerEvent],
        voided: Set<String>
    ) throws {
        let effectiveVoided = Self.resolvingCorrectionConflicts(
            in: ledger,
            preserving: voided
        )
        let availablePayloadCIDs = Set(objects.values.map { $0.cidLink.value })
        for event in ledger
        where event.wire.type == "Correction" && !Self.isVoided(event, in: effectiveVoided) {
            guard let payloadCIDLink = event.wire.payloadCIDLink else {
                throw SecureSyncStoreError.malformedBundle
            }
            guard availablePayloadCIDs.contains(payloadCIDLink) else {
                throw SecureSyncStoreError.replacementObjectNotFound(
                    PayloadCID(payloadCIDLink)
                )
            }
        }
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
    private static let syncSecretByteCount = 32
    private static let protectedLedgerEnvelopeVersion = 1
    private static let protectedLedgerEnvelopeKind = "radish-ledger-event"
    private static let protectedLedgerEnvelopeMagic = Data("radish-ledger-v1".utf8)
    private static let eventIDByteCount = 32
    private static let eventRefPrefix = "evt-v1-"
    /// Magic + origin + event id + AES-GCM nonce/tag. Depending on Base64
    /// alignment, protecting an old body adds no more than this many bytes.
    private static let protectedEventMaximumEncodedOverhead = 104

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

    private static func randomEventID() -> String {
        SymmetricKey(size: .bits256)
            .withUnsafeBytes { Data($0) }
            .map { String(format: "%02x", $0) }
            .joined()
    }

    private static func isValidEventID(_ value: String) -> Bool {
        value.utf8.count == 64
            && value.utf8.allSatisfy { byte in
                (48...57).contains(byte) || (97...102).contains(byte)
            }
    }

    private static func rawEventID(from value: String) -> Data? {
        guard isValidEventID(value) else { return nil }
        let bytes = Array(value.utf8)
        var raw = Data(capacity: eventIDByteCount)
        for index in stride(from: 0, to: bytes.count, by: 2) {
            guard let high = hexNibble(bytes[index]),
                let low = hexNibble(bytes[index + 1])
            else {
                return nil
            }
            raw.append((high << 4) | low)
        }
        return raw
    }

    private static func hexNibble(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 48...57: byte - 48
        case 97...102: byte - 87
        default: nil
        }
    }

    private static func maximumProtectedEventBodyEncodedBytes(_ legacyMaximum: Int) -> Int {
        let (maximum, overflow) = legacyMaximum.addingReportingOverflow(
            protectedEventMaximumEncodedOverhead
        )
        return overflow ? Int.max : maximum
    }

    private static func sortedLedger(_ events: [StoredLedgerEvent]) -> [StoredLedgerEvent] {
        events.sorted {
            if $0.wire.seq != $1.wire.seq { return $0.wire.seq < $1.wire.seq }
            return $0.eventID < $1.eventID
        }
    }

    private static func ledgerIndexedByEventID(
        _ events: [StoredLedgerEvent]
    ) throws -> [String: StoredLedgerEvent] {
        var indexed: [String: StoredLedgerEvent] = [:]
        for event in events {
            guard indexed[event.eventID] == nil else {
                throw InMemorySecureSyncStoreError.eventIdentityCollision(event.ref)
            }
            indexed[event.eventID] = event
        }
        return indexed
    }

    private static func isVoided(
        _ event: StoredLedgerEvent,
        in voided: Set<String>
    ) -> Bool {
        if voided.contains(event.ref.value) { return true }
        return event.origin == .legacyV2 && voided.contains("seq:\(event.wire.seq)")
    }

    /// Concurrent siblings form a max-register keyed by their stable random
    /// event identity. Losers remain in the ledger for auditability and are
    /// monotonically added to the voided set, so later merge order cannot
    /// reactivate an earlier conflict loser.
    private static func resolvingCorrectionConflicts(
        in ledger: [StoredLedgerEvent],
        preserving voided: Set<String>
    ) -> Set<String> {
        var siblings: [String: [StoredLedgerEvent]] = [:]
        for event in ledger where event.wire.type == "Correction" {
            guard let superseded = event.wire.supersedes else { continue }
            siblings[superseded, default: []].append(event)
        }
        var resolved = voided
        for group in siblings.values where group.count > 1 {
            guard let winner = group.max(by: { $0.eventID < $1.eventID }) else { continue }
            for event in group where event.eventID != winner.eventID {
                resolved.insert(event.ref.value)
            }
        }
        return resolved
    }

    private static func legacySequence(from value: String) -> UInt64? {
        guard value.hasPrefix("seq:") else { return nil }
        return UInt64(value.dropFirst("seq:".count))
    }

}

// swiftlint:enable file_length
