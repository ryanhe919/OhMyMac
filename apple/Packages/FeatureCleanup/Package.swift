// swift-tools-version: 6.0

import PackageDescription

let package = Package(
  name: "FeatureCleanup",
  platforms: [
    .macOS(.v15)
  ],
  products: [
    .library(name: "FeatureCleanup", targets: ["FeatureCleanup"])
  ],
  dependencies: [
    .package(path: "../OhMyMacCore"),
    .package(path: "../OhMyMacUI"),
  ],
  targets: [
    .target(
      name: "FeatureCleanup",
      dependencies: ["OhMyMacCore", "OhMyMacUI"],
      path: "Sources/FeatureCleanup"
    ),
    .testTarget(
      name: "FeatureCleanupTests",
      dependencies: ["FeatureCleanup", "OhMyMacCore", "OhMyMacUI"],
      path: "Tests/FeatureCleanupTests"
    ),
  ]
)
