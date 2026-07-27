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
}
