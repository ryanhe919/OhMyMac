// swift-tools-version: 6.0

import PackageDescription

let package = Package(
  name: "OhMyMacUI",
  defaultLocalization: "zh-Hans",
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
    ),
    .testTarget(
      name: "OhMyMacUITests",
      dependencies: ["OhMyMacUI"],
      path: "Tests/OhMyMacUITests"
    ),
  ]
)
