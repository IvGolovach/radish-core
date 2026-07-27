// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "RadishCore",
    platforms: [
        .iOS(.v18),
        .macOS(.v14)
    ],
    products: [
        .library(name: "RadishPrivacyKit", targets: ["RadishPrivacyKit"]),
        .library(name: "RadishPairing", targets: ["RadishPairing"])
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", from: "4.5.1")
    ],
    targets: [
        .target(
            name: "RadishPrivacyKit",
            dependencies: [.product(name: "Crypto", package: "swift-crypto")]
        ),
        .target(name: "RadishPairing"),
        .testTarget(
            name: "RadishPrivacyKitTests",
            dependencies: [
                "RadishPrivacyKit",
                .product(name: "Crypto", package: "swift-crypto")
            ]
        ),
        .testTarget(
            name: "RadishPairingTests",
            dependencies: ["RadishPairing"]
        )
    ]
)
