// SPDX-License-Identifier: Apache-2.0

import Foundation
import RadishPrivacyKit
import XCTest

final class PublicAPIUsageTests: XCTestCase {
    func testPublicSealedObjectRoundTrip() throws {
        // Synthetic test material only. Production integrations must generate
        // and store the 32-byte household secret as key material.
        let secret = Data(repeating: 0xA5, count: 32)
        let source: any SecureSyncStore = try InMemorySecureSyncStore(
            syncSecretData: secret
        )
        let record = Data("synthetic receipt".utf8)
        let stored = try source.putPrivateObject(canonicalBytes: record)
        let bundle = try source.exportSyncBundle()

        let replica: any SecureSyncStore = try InMemorySecureSyncStore(
            syncSecretData: secret
        )
        try replica.importSyncBundle(bundle)

        XCTAssertEqual(try replica.openPrivateObject(capID: stored.capID), record)
    }
}
