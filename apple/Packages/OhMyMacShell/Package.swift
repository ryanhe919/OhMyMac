// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "OhMyMacShell",
    platforms: [
        .macOS(.v15)
    ],
    products: [
        .library(name: "OhMyMacShell", targets: ["OhMyMacShell"])
    ],
    dependencies: [
        .package(path: "../OhMyMacCore"),
        .package(path: "../OhMyMacUI"),
        .package(path: "../FeatureSoftware"),
        .package(path: "../FeatureUninstaller"),
        .package(path: "../FeatureCleanup"),
    ],
    targets: [
        .target(
            name: "OhMyMacShell",
            dependencies: [
                "OhMyMacCore",
                "OhMyMacUI",
                "FeatureSoftware",
                "FeatureUninstaller",
                "FeatureCleanup",
            ],
            path: "Sources/OhMyMacShell"
        ),
        .testTarget(
            name: "OhMyMacVisualTests",
            dependencies: [
                "OhMyMacShell",
                "OhMyMacCore",
                "OhMyMacUI",
                "FeatureSoftware",
                "FeatureUninstaller",
                "FeatureCleanup",
            ],
            path: "Tests/OhMyMacVisualTests"
        ),
    ]
)
