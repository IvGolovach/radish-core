// SPDX-License-Identifier: Apache-2.0

import Foundation

/// What a pairing code carries: the household id and its 32-byte sync secret
/// (base64). Shown as a QR by the first device and scanned or entered by the partner.
/// The secret is the household key the local encrypted store is sealed
/// with, so pairing = both devices sharing it.
public struct PairingPayload: Equatable, Codable, Sendable {
    public let version: Int
    public let householdId: String
    public let syncSecretBase64: String
    public let cloudShareURLString: String?
    public let householdDisplayName: String?
    public let householdVerificationCode: String?
    public let createdAtMs: Int
    public let expiresAtMs: Int

    public init(
        householdId: String,
        syncSecretBase64: String,
        version: Int = PairingCoder.currentVersion,
        createdAtMs: Int = PairingCoder.currentTimeMs(),
        expiresAtMs: Int? = nil,
        cloudShareURLString: String? = nil,
        householdDisplayName: String? = nil,
        householdVerificationCode: String? = nil
    ) {
        self.version = version
        self.householdId = householdId
        self.syncSecretBase64 = syncSecretBase64
        self.cloudShareURLString = cloudShareURLString
        self.householdDisplayName = householdDisplayName
        self.householdVerificationCode = householdVerificationCode
        self.createdAtMs = createdAtMs
        if let expiresAtMs {
            self.expiresAtMs = expiresAtMs
        } else {
            let defaultExpiration = createdAtMs.addingReportingOverflow(PairingCoder.defaultTTLMillis)
            self.expiresAtMs = defaultExpiration.overflow ? createdAtMs : defaultExpiration.partialValue
        }
    }
}

public enum PairingError: Error, Equatable, Sendable {
    case malformed
    case unsupportedVersion
    case badSecret
    case expired
}

public enum PairingCoder {
    public static let currentVersion = 1
    public static let defaultTTLMillis = 15 * 60 * 1000
    /// Maximum UTF-8 size accepted by ``decode(_:nowMs:)``.
    public static let maximumEncodedCodeBytes = 8 * 1024
    /// Maximum JSON size accepted after Base64 decoding.
    public static let maximumDecodedPayloadBytes = 4 * 1024

    private static let prefix = "radish-pair:"
    private static let maximumHouseholdIDBytes = 256
    private static let maximumEncodedSecretBytes = 64
    private static let maximumCloudShareURLBytes = 2 * 1024
    private static let maximumHouseholdDisplayNameBytes = 256
    private static let maximumVerificationCodeBytes = 128

    public static func encode(_ payload: PairingPayload) -> String {
        let encoder = JSONEncoder()
        // A stable payload must render as a stable QR image. JSON object key
        // order is otherwise unspecified and can differ between encodes.
        encoder.outputFormatting = [.sortedKeys]
        let data = (try? encoder.encode(payload)) ?? Data()
        return prefix + data.base64EncodedString()
    }

    public static func decode(_ code: String, nowMs: Int = currentTimeMs()) throws -> PairingPayload {
        guard code.utf8.count <= maximumEncodedCodeBytes else { throw PairingError.malformed }
        let trimmed = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix(prefix) else { throw PairingError.malformed }
        guard let data = Data(base64Encoded: String(trimmed.dropFirst(prefix.count))) else {
            throw PairingError.malformed
        }
        guard data.count <= maximumDecodedPayloadBytes,
            let payload = try? JSONDecoder().decode(PairingPayload.self, from: data)
        else {
            throw PairingError.malformed
        }
        guard payload.version == currentVersion else { throw PairingError.unsupportedVersion }
        guard payload.householdId.utf8.count <= maximumHouseholdIDBytes,
            payload.syncSecretBase64.utf8.count <= maximumEncodedSecretBytes,
            fits(payload.cloudShareURLString, within: maximumCloudShareURLBytes),
            fits(payload.householdDisplayName, within: maximumHouseholdDisplayNameBytes),
            fits(payload.householdVerificationCode, within: maximumVerificationCodeBytes)
        else {
            throw PairingError.malformed
        }
        guard Data(base64Encoded: payload.syncSecretBase64)?.count == 32 else { throw PairingError.badSecret }
        guard payload.createdAtMs >= 0,
            payload.createdAtMs <= nowMs,
            payload.expiresAtMs > payload.createdAtMs
        else {
            throw PairingError.malformed
        }
        let validityWindow = payload.expiresAtMs.subtractingReportingOverflow(payload.createdAtMs)
        guard !validityWindow.overflow, validityWindow.partialValue <= defaultTTLMillis else {
            throw PairingError.malformed
        }
        guard payload.expiresAtMs >= nowMs else { throw PairingError.expired }
        return payload
    }

    public static func currentTimeMs() -> Int {
        Int(Date().timeIntervalSince1970 * 1000)
    }

    private static func fits(_ value: String?, within maximumBytes: Int) -> Bool {
        value.map { $0.utf8.count <= maximumBytes } ?? true
    }
}
