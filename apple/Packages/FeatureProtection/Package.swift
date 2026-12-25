// swift-tools-version: 6.0

import PackageDescription

let package = Package(
  name: "FeatureProtection",
  platforms: [
    .macOS(.v15)
  ],
  products: [
    .library(name: "FeatureProtection", targets: ["FeatureProtection"])
  ],
  dependencies: [
    .package(path: "../OhMyMacCore"),
    .package(path: "../OhMyMacUI"),
  ],
  targets: [
    .target(
      name: "FeatureProtection",
      dependencies: ["OhMyMacCore", "OhMyMacUI"],
      path: "Sources/FeatureProtection"
    ),
    .testTarget(
      name: "FeatureProtectionTests",
      dependencies: ["FeatureProtection", "OhMyMacCore", "OhMyMacUI"],
      path: "Tests/FeatureProtectionTests"
    ),
  ]
)
