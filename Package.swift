// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "KlavoSwift",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "KlavoSwift",
            targets: ["KlavoSwift"]
        ),
    ],
    targets: [
        .target(
            name: "KlavoSwift",
            path: "Sources/KlavoSwift",
            resources: [
                .process("PrivacyInfo.xcprivacy"),
            ]
        ),
        .testTarget(
            name: "KlavoSwiftTests",
            dependencies: ["KlavoSwift"],
            path: "Tests/KlavoSwiftTests"
        ),
    ]
)
