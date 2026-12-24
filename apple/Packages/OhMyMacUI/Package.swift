// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "OhMyMacUI",
    platforms: [
        .macOS(.v15)
    ],
    products: [
        .library(name: "OhMyMacUI", targets: ["OhMyMacUI"])
    ],
    targets: [
        .target(
            name: "OhMyMacUI",
            path: "Sources/OhMyMacUI",
            resources: [.process("Resources")]
        )
    ]
)
