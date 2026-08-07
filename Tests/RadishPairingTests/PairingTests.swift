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

    private func assertMalformed(_ code: String, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertThrowsError(try PairingCoder.decode(code), file: file, line: line) { error in
            XCTAssertEqual(error as? PairingError, .malformed, file: file, line: line)
        }
    }
}
