// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "FeatureUninstaller",
    platforms: [
        .macOS(.v15)
    ],
    products: [
        .library(name: "FeatureUninstaller", targets: ["FeatureUninstaller"])
    ],
    dependencies: [
        .package(path: "../OhMyMacCore"),
        .package(path: "../OhMyMacUI"),
    ],
    targets: [
        .target(
            name: "FeatureUninstaller",
            dependencies: ["OhMyMacCore", "OhMyMacUI"],
            path: "Sources/FeatureUninstaller"
        )
    ]
)
