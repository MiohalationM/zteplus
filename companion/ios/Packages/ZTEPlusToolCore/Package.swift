// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "ZTEPlusToolCore",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "ZTEPlusToolCore",
            targets: ["ZTEPlusToolCore"]
        ),
    ],
    targets: [
        .target(
            name: "ZTEPlusToolCore"
        ),
        .testTarget(
            name: "ZTEPlusToolCoreTests",
            dependencies: ["ZTEPlusToolCore"]
        ),
    ]
)
