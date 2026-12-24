// swift-tools-version: 6.0

import PackageDescription

let package = Package(
  name: "FeatureClutter",
  platforms: [
    .macOS(.v15)
  ],
  products: [
    .library(name: "FeatureClutter", targets: ["FeatureClutter"])
  ],
  dependencies: [
    .package(path: "../OhMyMacCore"),
    .package(path: "../OhMyMacUI"),
  ],
  targets: [
    .target(
      name: "FeatureClutter",
      dependencies: ["OhMyMacCore", "OhMyMacUI"],
      path: "Sources/FeatureClutter"
    ),
    .testTarget(
      name: "FeatureClutterTests",
      dependencies: ["FeatureClutter", "OhMyMacCore", "OhMyMacUI"],
      path: "Tests/FeatureClutterTests"
    ),
  ]
)
