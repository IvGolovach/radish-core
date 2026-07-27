// SPDX-License-Identifier: Apache-2.0

import XCTest

@testable import RadishPrivacyKit

final class RadishPrivacyKitTests: XCTestCase {

    // Smoke test: the module links and exposes a well-formed version.
    func testExposesSemanticVersion() {
        let version = RadishPrivacyKit.version
        XCTAssertFalse(version.isEmpty)
        XCTAssertNotNil(version.range(of: #"^\d+\.\d+\.\d+$"#, options: .regularExpression))
    }
}
