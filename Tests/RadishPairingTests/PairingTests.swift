// SPDX-License-Identifier: Apache-2.0

import Foundation
import XCTest

@testable import RadishPairing

final class PairingTests: XCTestCase {

    private let secret = Data(repeating: 7, count: 32).base64EncodedString()

    func testRoundTrip() throws {
        let payload = PairingPayload(
            householdId: "hh-1",
            syncSecretBase64: secret,
            createdAtMs: 1_000,
            expiresAtMs: 61_000
        )
        let decoded = try PairingCoder.decode(PairingCoder.encode(payload), nowMs: 2_000)
        XCTAssertEqual(decoded, payload)
    }

    func testCloudShareURLRoundTrip() throws {
        let payload = PairingPayload(
            householdId: "hh-1",
            syncSecretBase64: secret,
            createdAtMs: 1_000,
            expiresAtMs: 61_000,
            cloudShareURLString: "https://www.icloud.com/share/example"
        )

        let decoded = try PairingCoder.decode(PairingCoder.encode(payload), nowMs: 2_000)

        XCTAssertEqual(decoded.cloudShareURLString, "https://www.icloud.com/share/example")
    }

    func testEncodingIsDeterministicForAStablePayload() {
        let payload = PairingPayload(
            householdId: "hh-stable",
            syncSecretBase64: secret,
            createdAtMs: 1_000,
            expiresAtMs: 61_000,
            cloudShareURLString: "https://www.icloud.com/share/example",
            householdDisplayName: "Our household",
            householdVerificationCode: "ABC-123"
        )

        let encodings = Set(
            (0..<20).map { _ in PairingCoder.encode(payload) }
        )

        XCTAssertEqual(encodings.count, 1)
    }

    func testExpiredCode() {
        let payload = PairingPayload(
            householdId: "hh",
            syncSecretBase64: secret,
            createdAtMs: 1_000,
            expiresAtMs: 2_000
        )

        XCTAssertThrowsError(try PairingCoder.decode(PairingCoder.encode(payload), nowMs: 3_000)) { error in
            XCTAssertEqual(error as? PairingError, .expired)
        }
    }

    func testValidityWindowCannotExceedDefaultTTL() throws {
        let maximumWindow = PairingPayload(
            householdId: "hh",
            syncSecretBase64: secret,
            createdAtMs: 1_000,
            expiresAtMs: 1_000 + PairingCoder.defaultTTLMillis
        )
        let code = PairingCoder.encode(maximumWindow)
        XCTAssertEqual(try PairingCoder.decode(code, nowMs: 2_000), maximumWindow)
        XCTAssertEqual(try PairingCoder.decode(code, nowMs: maximumWindow.expiresAtMs), maximumWindow)

        let oversizedWindow = PairingPayload(
            householdId: "hh",
            syncSecretBase64: secret,
            createdAtMs: 1_000,
            expiresAtMs: 1_001 + PairingCoder.defaultTTLMillis
        )
        assertMalformed(PairingCoder.encode(oversizedWindow), nowMs: 2_000)
    }

    func testInvalidPairingDatesAreRejected() {
        let invalidPayloads = [
            PairingPayload(
                householdId: "hh",
                syncSecretBase64: secret,
                createdAtMs: 2_001,
                expiresAtMs: 3_000
            ),
            PairingPayload(
                householdId: "hh",
                syncSecretBase64: secret,
                createdAtMs: 3_000,
                expiresAtMs: 2_500
            ),
            PairingPayload(
                householdId: "hh",
                syncSecretBase64: secret,
                createdAtMs: 2_000,
                expiresAtMs: 2_000
            ),
            PairingPayload(
                householdId: "hh",
                syncSecretBase64: secret,
                createdAtMs: -1,
                expiresAtMs: 1_000
            ),
            PairingPayload(
                householdId: "hh",
                syncSecretBase64: secret,
                createdAtMs: Int.min,
                expiresAtMs: Int.max
            )
        ]

        for payload in invalidPayloads {
            assertMalformed(PairingCoder.encode(payload), nowMs: 2_000)
        }
    }

    func testDefaultExpirationAvoidsIntegerOverflow() {
        let payload = PairingPayload(
            householdId: "hh",
            syncSecretBase64: secret,
            createdAtMs: Int.max
        )

        XCTAssertEqual(payload.expiresAtMs, Int.max)
        assertMalformed(PairingCoder.encode(payload), nowMs: 2_000)
    }

    func testMalformed() {
        XCTAssertThrowsError(try PairingCoder.decode("nope")) { error in
            XCTAssertTrue(error is PairingError)
        }
        XCTAssertThrowsError(try PairingCoder.decode("radish-pair:not-base64!!")) { error in
            XCTAssertTrue(error is PairingError)
        }
    }

    func testBadSecret() {
        let payload = PairingPayload(
            householdId: "hh",
            syncSecretBase64: Data(repeating: 1, count: 8).base64EncodedString()
        )
        XCTAssertThrowsError(try PairingCoder.decode(PairingCoder.encode(payload))) { error in
            XCTAssertEqual(error as? PairingError, .badSecret)
        }
    }

    func testFutureVersionIsRejected() {
        let payload = PairingPayload(householdId: "hh", syncSecretBase64: secret, version: 99)
        XCTAssertThrowsError(try PairingCoder.decode(PairingCoder.encode(payload))) { error in
            XCTAssertEqual(error as? PairingError, .unsupportedVersion)
        }
    }

    func testMaximumFieldSizesRoundTrip() throws {
        let payload = PairingPayload(
            householdId: String(repeating: "h", count: 256),
            syncSecretBase64: secret,
            createdAtMs: 1_000,
            expiresAtMs: 61_000,
            cloudShareURLString: String(repeating: "u", count: 2 * 1024),
            householdDisplayName: String(repeating: "n", count: 256),
            householdVerificationCode: String(repeating: "v", count: 128)
        )

        let code = PairingCoder.encode(payload)

        XCTAssertLessThanOrEqual(code.utf8.count, PairingCoder.maximumEncodedCodeBytes)
        XCTAssertEqual(try PairingCoder.decode(code, nowMs: 2_000), payload)
    }

    func testPairingFieldLimitsUseUTF8ByteCounts() throws {
        let twoByteCharacter = "\u{00E9}"
        let payload = PairingPayload(
            householdId: String(repeating: twoByteCharacter, count: 128),
            syncSecretBase64: secret,
            createdAtMs: 1_000,
            expiresAtMs: 61_000,
            cloudShareURLString: String(repeating: twoByteCharacter, count: 1_024),
            householdDisplayName: String(repeating: twoByteCharacter, count: 128),
            householdVerificationCode: String(repeating: twoByteCharacter, count: 64)
        )

        let code = PairingCoder.encode(payload)

        XCTAssertLessThanOrEqual(code.utf8.count, PairingCoder.maximumEncodedCodeBytes)
        XCTAssertEqual(try PairingCoder.decode(code, nowMs: 2_000), payload)

        let oversizedPayloads = [
            PairingPayload(
                householdId: String(repeating: twoByteCharacter, count: 129),
                syncSecretBase64: secret
            ),
            PairingPayload(
                householdId: "hh",
                syncSecretBase64: secret,
                cloudShareURLString: String(repeating: twoByteCharacter, count: 1_025)
            ),
            PairingPayload(
                householdId: "hh",
                syncSecretBase64: secret,
                householdDisplayName: String(repeating: twoByteCharacter, count: 129)
            ),
            PairingPayload(
                householdId: "hh",
                syncSecretBase64: secret,
                householdVerificationCode: String(repeating: twoByteCharacter, count: 65)
            )
        ]

        for oversizedPayload in oversizedPayloads {
            assertMalformed(PairingCoder.encode(oversizedPayload))
        }
    }

    func testOversizedPairingFieldsAreRejected() {
        let payloads = [
            PairingPayload(householdId: String(repeating: "h", count: 257), syncSecretBase64: secret),
            PairingPayload(
                householdId: "hh",
                syncSecretBase64: String(repeating: "A", count: 65)
            ),
            PairingPayload(
                householdId: "hh",
                syncSecretBase64: secret,
                cloudShareURLString: String(repeating: "u", count: 2 * 1024 + 1)
            ),
            PairingPayload(
                householdId: "hh",
                syncSecretBase64: secret,
                householdDisplayName: String(repeating: "n", count: 257)
            ),
            PairingPayload(
                householdId: "hh",
                syncSecretBase64: secret,
                householdVerificationCode: String(repeating: "v", count: 129)
            )
        ]

        for payload in payloads {
            assertMalformed(PairingCoder.encode(payload))
        }
    }

    func testOversizedDecodedPayloadIsRejectedBeforeJSONDecode() {
        let code = rawCodeWithIgnoredPadding(byteCount: PairingCoder.maximumDecodedPayloadBytes)
        let encodedJSON = String(code.dropFirst("radish-pair:".count))
        let decodedByteCount = Data(base64Encoded: encodedJSON)?.count

        XCTAssertLessThan(code.utf8.count, PairingCoder.maximumEncodedCodeBytes)
        XCTAssertGreaterThan(decodedByteCount ?? 0, PairingCoder.maximumDecodedPayloadBytes)
        assertMalformed(code)
    }

    func testOversizedEncodedCodeIsRejected() {
        let code = rawCodeWithIgnoredPadding(byteCount: PairingCoder.maximumEncodedCodeBytes)

        XCTAssertGreaterThan(code.utf8.count, PairingCoder.maximumEncodedCodeBytes)
        assertMalformed(code)
    }

    private func rawCodeWithIgnoredPadding(byteCount: Int) -> String {
        let padding = String(repeating: "p", count: byteCount)
        let json = """
            {"createdAtMs":1000,"expiresAtMs":61000,"householdId":"hh","padding":"\(padding)",\
            "syncSecretBase64":"\(secret)","version":1}
            """
        return "radish-pair:" + Data(json.utf8).base64EncodedString()
    }

    private func assertMalformed(
        _ code: String,
        nowMs: Int = PairingCoder.currentTimeMs(),
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(try PairingCoder.decode(code, nowMs: nowMs), file: file, line: line) { error in
            XCTAssertEqual(error as? PairingError, .malformed, file: file, line: line)
        }
    }
}
