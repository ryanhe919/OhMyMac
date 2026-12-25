// swift-tools-version: 6.0

import PackageDescription

let package = Package(
  name: "FeatureCloudEmail",
  platforms: [
    .macOS(.v15)
  ],
  products: [
    .library(name: "FeatureCloudEmail", targets: ["FeatureCloudEmail"])
  ],
  dependencies: [
    .package(path: "../OhMyMacCore"),
    .package(path: "../OhMyMacUI"),
  ],
  targets: [
    .target(
      name: "FeatureCloudEmail",
      dependencies: ["OhMyMacCore", "OhMyMacUI"],
      path: "Sources/FeatureCloudEmail"
    ),
    .testTarget(
      name: "FeatureCloudEmailTests",
      dependencies: ["FeatureCloudEmail", "OhMyMacCore", "OhMyMacUI"],
      path: "Tests/FeatureCloudEmailTests"
    ),
  ]
)
