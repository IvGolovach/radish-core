// SPDX-License-Identifier: Apache-2.0
// Part of RadishPrivacyKit — the open, auditable boundary of Radish.

import Foundation

/// Schema-aware, allocation-bounded validation performed before Foundation
/// materializes an untrusted sync-bundle object graph.
enum SyncBundleJSONPreflight {
    struct Result {
        let containsAuthenticationMetadata: Bool
    }

    enum ValidationError: Error {
        case malformedJSON
    }

    static func validate(
        _ data: Data,
        limits: SyncBundleLimits,
        maximumEventBodyEncodedBytes: Int
    ) throws -> Result {
        try data.withUnsafeBytes { rawBuffer -> Result in
            var parser = Parser(
                bytes: rawBuffer.bindMemory(to: UInt8.self),
                limits: limits,
                maximumEventBodyEncodedBytes: maximumEventBodyEncodedBytes
            )
            return try parser.parseRoot()
        }
    }
}

private extension SyncBundleJSONPreflight {
    struct Parser {
        private var cursor: SyncBundleJSONCursor
        private let limits: SyncBundleLimits
        private let maximumObjectBase64Bytes: Int
        private let maximumEventBodyEncodedBytes: Int
        private var cumulativeObjectBytes = 0

        init(
            bytes: UnsafeBufferPointer<UInt8>,
            limits: SyncBundleLimits,
            maximumEventBodyEncodedBytes: Int
        ) {
            self.cursor = SyncBundleJSONCursor(bytes: bytes)
            self.limits = limits
            self.maximumObjectBase64Bytes = SyncBundleLimits.maximumBase64Length(
                forDecodedByteCount: limits.maxObjectBytes
            )
            self.maximumEventBodyEncodedBytes = maximumEventBodyEncodedBytes
        }

        mutating func parseRoot() throws -> Result {
            cursor.skipWhitespace()
            try cursor.expect(0x7B)  // {
            var seenKeys: Set<String> = []
            var containsAuthenticationMetadata = false

            cursor.skipWhitespace()
            if cursor.consume(0x7D) {  // }
                try cursor.finishDocument()
                return Result(containsAuthenticationMetadata: false)
            }

            while true {
                let key = try parseKey()
                guard seenKeys.insert(key).inserted else { throw ValidationError.malformedJSON }
                cursor.skipWhitespace()
                try cursor.expect(0x3A)  // :
                cursor.skipWhitespace()
                try parseRootValue(
                    for: key,
                    containsAuthenticationMetadata: &containsAuthenticationMetadata
                )

                cursor.skipWhitespace()
                if cursor.consume(0x7D) { break }  // }
                try cursor.expect(0x2C)  // ,
                cursor.skipWhitespace()
            }

            try cursor.finishDocument()
            return Result(containsAuthenticationMetadata: containsAuthenticationMetadata)
        }

        private mutating func parseRootValue(
            for key: String,
            containsAuthenticationMetadata: inout Bool
        ) throws {
            switch key {
            case "objects":
                try parseArray(maximumCount: limits.maxObjectCount, resource: .objects) {
                    try $0.parseBundleObject()
                }
            case "ledger":
                try parseArray(
                    maximumCount: limits.maxLedgerEventCount,
                    resource: .ledgerEvents
                ) {
                    try $0.parseLedgerEvent()
                }
            case "voided":
                try parseMetadataArray()
            case "tombstones":
                if !cursor.consumeNull() {
                    try parseMetadataArray()
                }
            case "nextSeq":
                try cursor.parseNumber()
            case "version":
                containsAuthenticationMetadata = true
                try cursor.parseNumber()
            case "authenticationTagB64":
                containsAuthenticationMetadata = true
                _ = try cursor.parseString(
                    budget: SyncBundleJSONStringBudget(
                        maximumUTF8Bytes: 44,
                        resource: nil,
                        capture: false
                    )
                )
            default:
                throw ValidationError.malformedJSON
            }
        }

        private mutating func parseMetadataArray() throws {
            try parseArray(
                maximumCount: limits.maxMetadataEntryCount,
                resource: .metadataEntries
            ) {
                _ = try $0.cursor.parseString(
                    budget: SyncBundleJSONStringBudget(
                        maximumUTF8Bytes: $0.limits.maxIdentifierBytes,
                        resource: .identifierBytes,
                        capture: false
                    )
                )
            }
        }

        private mutating func parseBundleObject() throws {
            try cursor.expect(0x7B)  // {
            var seenKeys: Set<String> = []
            cursor.skipWhitespace()
            if cursor.consume(0x7D) { return }  // }

            while true {
                let key = try parseKey()
                guard seenKeys.insert(key).inserted else { throw ValidationError.malformedJSON }
                cursor.skipWhitespace()
                try cursor.expect(0x3A)  // :
                cursor.skipWhitespace()
                try parseBundleObjectValue(for: key)

                cursor.skipWhitespace()
                if cursor.consume(0x7D) { return }  // }
                try cursor.expect(0x2C)  // ,
                cursor.skipWhitespace()
            }
        }

        private mutating func parseBundleObjectValue(for key: String) throws {
            switch key {
            case "capID", "cidLink":
                _ = try cursor.parseString(
                    budget: SyncBundleJSONStringBudget(
                        maximumUTF8Bytes: limits.maxIdentifierBytes,
                        resource: .identifierBytes,
                        capture: false
                    )
                )
            case "combinedB64":
                let encoded = try cursor.parseString(
                    budget: SyncBundleJSONStringBudget(
                        maximumUTF8Bytes: maximumObjectBase64Bytes,
                        resource: .objectBytes,
                        capture: false,
                        validateBase64: true
                    )
                )
                guard let decodedByteCount = encoded.base64DecodedByteCount else {
                    throw ValidationError.malformedJSON
                }
                guard decodedByteCount <= limits.maxObjectBytes else {
                    throw SyncBundleError.bundleResourceLimitExceeded(.objectBytes)
                }
                let (newTotal, overflow) =
                    cumulativeObjectBytes
                    .addingReportingOverflow(decodedByteCount)
                guard !overflow, newTotal <= limits.maxCumulativeObjectBytes else {
                    throw SyncBundleError.bundleResourceLimitExceeded(.cumulativeObjectBytes)
                }
                cumulativeObjectBytes = newTotal
            default:
                throw ValidationError.malformedJSON
            }
        }

        private mutating func parseLedgerEvent() throws {
            try cursor.expect(0x7B)  // {
            var seenKeys: Set<String> = []
            cursor.skipWhitespace()
            if cursor.consume(0x7D) { return }  // }

            while true {
                let key = try parseKey()
                guard seenKeys.insert(key).inserted else { throw ValidationError.malformedJSON }
                cursor.skipWhitespace()
                try cursor.expect(0x3A)  // :
                cursor.skipWhitespace()
                try parseLedgerEventValue(for: key)

                cursor.skipWhitespace()
                if cursor.consume(0x7D) { return }  // }
                try cursor.expect(0x2C)  // ,
                cursor.skipWhitespace()
            }
        }

        private mutating func parseLedgerEventValue(for key: String) throws {
            let identifierBudget = SyncBundleJSONStringBudget(
                maximumUTF8Bytes: limits.maxIdentifierBytes,
                resource: .identifierBytes,
                capture: false
            )
            switch key {
            case "seq":
                try cursor.parseNumber()
            case "type":
                _ = try cursor.parseString(budget: identifierBudget)
            case "bodyB64":
                _ = try cursor.parseString(
                    budget: SyncBundleJSONStringBudget(
                        maximumUTF8Bytes: maximumEventBodyEncodedBytes,
                        resource: .eventBodyBytes,
                        capture: false
                    )
                )
            case "supersedes", "payloadCIDLink":
                if !cursor.consumeNull() {
                    _ = try cursor.parseString(budget: identifierBudget)
                }
            default:
                throw ValidationError.malformedJSON
            }
        }

        private mutating func parseArray(
            maximumCount: Int,
            resource: SyncBundleResource,
            parseElement: (inout Self) throws -> Void
        ) throws {
            try cursor.expect(0x5B)  // [
            cursor.skipWhitespace()
            if cursor.consume(0x5D) { return }  // ]

            var count = 0
            while true {
                let (nextCount, overflow) = count.addingReportingOverflow(1)
                guard !overflow, nextCount <= maximumCount else {
                    throw SyncBundleError.bundleResourceLimitExceeded(resource)
                }
                count = nextCount
                try parseElement(&self)
                cursor.skipWhitespace()
                if cursor.consume(0x5D) { return }  // ]
                try cursor.expect(0x2C)  // ,
                cursor.skipWhitespace()
            }
        }

        private mutating func parseKey() throws -> String {
            let parsed = try cursor.parseString(
                budget: SyncBundleJSONStringBudget(
                    maximumUTF8Bytes: 64,
                    resource: nil,
                    capture: true
                )
            )
            guard let key = parsed.captured else { throw ValidationError.malformedJSON }
            return key
        }

    }

}
