// SPDX-License-Identifier: Apache-2.0
// Part of RadishPrivacyKit — the open, auditable boundary of Radish.

import Foundation

struct SyncBundleJSONParsedString {
    let captured: String?
    let utf8Count: Int
    let base64DecodedByteCount: Int?
}

struct SyncBundleJSONStringBudget {
    let maximumUTF8Bytes: Int
    let resource: SyncBundleResource?
    let capture: Bool
    let validateBase64: Bool

    init(
        maximumUTF8Bytes: Int,
        resource: SyncBundleResource?,
        capture: Bool,
        validateBase64: Bool = false
    ) {
        self.maximumUTF8Bytes = maximumUTF8Bytes
        self.resource = resource
        self.capture = capture
        self.validateBase64 = validateBase64
    }
}

private struct SyncBundleBase64LengthCounter {
    private var encodedByteCount = 0
    private var alphabetByteCount = 0
    private var paddingByteCount = 0
    private var sawPadding = false

    mutating func append<Decoded: Collection>(
        contentsOf decoded: Decoded
    ) throws where Decoded.Element == UInt8 {
        for byte in decoded {
            let (newEncodedByteCount, encodedCountOverflow) =
                encodedByteCount.addingReportingOverflow(1)
            guard !encodedCountOverflow else {
                throw SyncBundleJSONPreflight.ValidationError.malformedJSON
            }
            encodedByteCount = newEncodedByteCount

            switch byte {
            case 0x41...0x5A, 0x61...0x7A, 0x30...0x39, 0x2B, 0x2F:
                guard !sawPadding else {
                    throw SyncBundleJSONPreflight.ValidationError.malformedJSON
                }
                alphabetByteCount += 1
            case 0x3D:  // =
                sawPadding = true
                paddingByteCount += 1
                guard paddingByteCount <= 2 else {
                    throw SyncBundleJSONPreflight.ValidationError.malformedJSON
                }
            default:
                throw SyncBundleJSONPreflight.ValidationError.malformedJSON
            }
        }
    }

    func decodedByteCount() throws -> Int {
        guard encodedByteCount.isMultiple(of: 4) else {
            throw SyncBundleJSONPreflight.ValidationError.malformedJSON
        }
        switch paddingByteCount {
        case 0:
            guard alphabetByteCount.isMultiple(of: 4) else {
                throw SyncBundleJSONPreflight.ValidationError.malformedJSON
            }
        case 1:
            guard alphabetByteCount % 4 == 3 else {
                throw SyncBundleJSONPreflight.ValidationError.malformedJSON
            }
        case 2:
            guard alphabetByteCount % 4 == 2 else {
                throw SyncBundleJSONPreflight.ValidationError.malformedJSON
            }
        default:
            throw SyncBundleJSONPreflight.ValidationError.malformedJSON
        }

        let (decodedWithoutPadding, multiplicationOverflow) =
            (encodedByteCount / 4).multipliedReportingOverflow(by: 3)
        let (decodedCount, subtractionOverflow) =
            decodedWithoutPadding.subtractingReportingOverflow(paddingByteCount)
        guard !multiplicationOverflow, !subtractionOverflow else {
            throw SyncBundleJSONPreflight.ValidationError.malformedJSON
        }
        return decodedCount
    }
}

struct SyncBundleJSONCursor {
    private let bytes: UnsafeBufferPointer<UInt8>
    private var index = 0

    init(bytes: UnsafeBufferPointer<UInt8>) {
        self.bytes = bytes
    }

    mutating func parseString(
        budget: SyncBundleJSONStringBudget
    ) throws -> SyncBundleJSONParsedString {
        try expect(0x22)  // "
        var capturedBytes: [UInt8] = []
        if budget.capture {
            capturedBytes.reserveCapacity(min(budget.maximumUTF8Bytes, 64))
        }
        var utf8Count = 0
        var base64Counter = budget.validateBase64 ? SyncBundleBase64LengthCounter() : nil

        while index < bytes.count {
            let byte = bytes[index]
            index += 1
            if byte == 0x22 {  // "
                return try finishString(
                    capturedBytes: capturedBytes,
                    utf8Count: utf8Count,
                    capture: budget.capture,
                    base64Counter: base64Counter
                )
            }
            if byte == 0x5C {  // \
                try parseEscape(
                    capturedBytes: &capturedBytes,
                    utf8Count: &utf8Count,
                    base64Counter: &base64Counter,
                    budget: budget
                )
                continue
            }
            guard byte >= 0x20 else {
                throw SyncBundleJSONPreflight.ValidationError.malformedJSON
            }
            try appendDecodedBytes(
                repeatElement(byte, count: 1),
                capturedBytes: &capturedBytes,
                utf8Count: &utf8Count,
                base64Counter: &base64Counter,
                budget: budget
            )
        }
        throw SyncBundleJSONPreflight.ValidationError.malformedJSON
    }

    mutating func parseNumber() throws {
        let start = index
        _ = consume(0x2D)  // -
        try parseIntegerPart()
        try parseFractionIfPresent()
        try parseExponentIfPresent()
        guard index - start <= 32 else {
            throw SyncBundleJSONPreflight.ValidationError.malformedJSON
        }
    }

    mutating func consumeNull() -> Bool {
        let nullBytes: [UInt8] = [0x6E, 0x75, 0x6C, 0x6C]
        guard index + nullBytes.count <= bytes.count else { return false }
        for offset in nullBytes.indices where bytes[index + offset] != nullBytes[offset] {
            return false
        }
        index += nullBytes.count
        return true
    }

    mutating func finishDocument() throws {
        skipWhitespace()
        guard index == bytes.count else {
            throw SyncBundleJSONPreflight.ValidationError.malformedJSON
        }
    }

    mutating func skipWhitespace() {
        while index < bytes.count {
            switch bytes[index] {
            case 0x20, 0x09, 0x0A, 0x0D:
                index += 1
            default:
                return
            }
        }
    }

    mutating func expect(_ byte: UInt8) throws {
        guard consume(byte) else {
            throw SyncBundleJSONPreflight.ValidationError.malformedJSON
        }
    }

    mutating func consume(_ byte: UInt8) -> Bool {
        guard index < bytes.count, bytes[index] == byte else { return false }
        index += 1
        return true
    }
}

private extension SyncBundleJSONCursor {
    private func finishString(
        capturedBytes: [UInt8],
        utf8Count: Int,
        capture: Bool,
        base64Counter: SyncBundleBase64LengthCounter?
    ) throws -> SyncBundleJSONParsedString {
        let base64DecodedByteCount = try base64Counter?.decodedByteCount()
        guard capture else {
            return SyncBundleJSONParsedString(
                captured: nil,
                utf8Count: utf8Count,
                base64DecodedByteCount: base64DecodedByteCount
            )
        }
        guard let value = String(bytes: capturedBytes, encoding: .utf8) else {
            throw SyncBundleJSONPreflight.ValidationError.malformedJSON
        }
        return SyncBundleJSONParsedString(
            captured: value,
            utf8Count: utf8Count,
            base64DecodedByteCount: base64DecodedByteCount
        )
    }

    private mutating func parseEscape(
        capturedBytes: inout [UInt8],
        utf8Count: inout Int,
        base64Counter: inout SyncBundleBase64LengthCounter?,
        budget: SyncBundleJSONStringBudget
    ) throws {
        guard index < bytes.count else {
            throw SyncBundleJSONPreflight.ValidationError.malformedJSON
        }
        let escape = bytes[index]
        index += 1
        let decoded: [UInt8]
        switch escape {
        case 0x22, 0x5C, 0x2F:
            decoded = [escape]
        case 0x62:
            decoded = [0x08]
        case 0x66:
            decoded = [0x0C]
        case 0x6E:
            decoded = [0x0A]
        case 0x72:
            decoded = [0x0D]
        case 0x74:
            decoded = [0x09]
        case 0x75:
            decoded = try parseUnicodeEscape()
        default:
            throw SyncBundleJSONPreflight.ValidationError.malformedJSON
        }
        try appendDecodedBytes(
            decoded,
            capturedBytes: &capturedBytes,
            utf8Count: &utf8Count,
            base64Counter: &base64Counter,
            budget: budget
        )
    }

    private mutating func parseUnicodeEscape() throws -> [UInt8] {
        let first = try parseHexQuad()
        let scalarValue: UInt32
        if (0xD800...0xDBFF).contains(first) {
            guard index + 1 < bytes.count,
                bytes[index] == 0x5C,
                bytes[index + 1] == 0x75
            else {
                throw SyncBundleJSONPreflight.ValidationError.malformedJSON
            }
            index += 2
            let second = try parseHexQuad()
            guard (0xDC00...0xDFFF).contains(second) else {
                throw SyncBundleJSONPreflight.ValidationError.malformedJSON
            }
            scalarValue = 0x10000 + (UInt32(first - 0xD800) << 10) + UInt32(second - 0xDC00)
        } else {
            guard !(0xDC00...0xDFFF).contains(first) else {
                throw SyncBundleJSONPreflight.ValidationError.malformedJSON
            }
            scalarValue = UInt32(first)
        }
        guard let scalar = UnicodeScalar(scalarValue) else {
            throw SyncBundleJSONPreflight.ValidationError.malformedJSON
        }
        return Array(String(scalar).utf8)
    }

    private mutating func parseHexQuad() throws -> UInt16 {
        guard index + 4 <= bytes.count else {
            throw SyncBundleJSONPreflight.ValidationError.malformedJSON
        }
        var value: UInt16 = 0
        for _ in 0..<4 {
            guard let nibble = Self.hexNibble(bytes[index]) else {
                throw SyncBundleJSONPreflight.ValidationError.malformedJSON
            }
            index += 1
            value = (value << 4) | UInt16(nibble)
        }
        return value
    }

    private func appendDecodedBytes<Decoded: Collection>(
        _ decoded: Decoded,
        capturedBytes: inout [UInt8],
        utf8Count: inout Int,
        base64Counter: inout SyncBundleBase64LengthCounter?,
        budget: SyncBundleJSONStringBudget
    ) throws where Decoded.Element == UInt8 {
        let (newCount, overflow) = utf8Count.addingReportingOverflow(decoded.count)
        guard !overflow, newCount <= budget.maximumUTF8Bytes else {
            if let resource = budget.resource {
                throw SyncBundleError.bundleResourceLimitExceeded(resource)
            }
            throw SyncBundleJSONPreflight.ValidationError.malformedJSON
        }
        utf8Count = newCount
        try base64Counter?.append(contentsOf: decoded)
        if budget.capture { capturedBytes.append(contentsOf: decoded) }
    }

    private mutating func parseIntegerPart() throws {
        guard index < bytes.count else {
            throw SyncBundleJSONPreflight.ValidationError.malformedJSON
        }
        if consume(0x30) {  // 0
            if index < bytes.count, (0x30...0x39).contains(bytes[index]) {
                throw SyncBundleJSONPreflight.ValidationError.malformedJSON
            }
            return
        }
        guard consumeDigit(in: 0x31...0x39) else {
            throw SyncBundleJSONPreflight.ValidationError.malformedJSON
        }
        while consumeDigit(in: 0x30...0x39) {}
    }

    private mutating func parseFractionIfPresent() throws {
        guard consume(0x2E) else { return }  // .
        guard consumeDigit(in: 0x30...0x39) else {
            throw SyncBundleJSONPreflight.ValidationError.malformedJSON
        }
        while consumeDigit(in: 0x30...0x39) {}
    }

    private mutating func parseExponentIfPresent() throws {
        guard consume(0x65) || consume(0x45) else { return }  // e/E
        _ = consume(0x2B) || consume(0x2D)
        guard consumeDigit(in: 0x30...0x39) else {
            throw SyncBundleJSONPreflight.ValidationError.malformedJSON
        }
        while consumeDigit(in: 0x30...0x39) {}
    }

    private mutating func consumeDigit(in range: ClosedRange<UInt8>) -> Bool {
        guard index < bytes.count, range.contains(bytes[index]) else { return false }
        index += 1
        return true
    }

    private static func hexNibble(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 0x30...0x39: byte - 0x30
        case 0x41...0x46: byte - 0x37
        case 0x61...0x66: byte - 0x57
        default: nil
        }
    }
}
