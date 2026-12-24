// swift-tools-version: 6.0

import PackageDescription

let package = Package(
  name: "FeatureSpaceLens",
  platforms: [
    .macOS(.v15)
  ],
  products: [
    .library(name: "FeatureSpaceLens", targets: ["FeatureSpaceLens"])
  ],
  dependencies: [
    .package(path: "../OhMyMacCore"),
    .package(path: "../OhMyMacUI"),
  ],
  targets: [
    .target(
      name: "FeatureSpaceLens",
      dependencies: ["OhMyMacCore", "OhMyMacUI"],
      path: "Sources/FeatureSpaceLens"
    ),
    .testTarget(
      name: "FeatureSpaceLensTests",
      dependencies: ["FeatureSpaceLens", "OhMyMacCore", "OhMyMacUI"],
      path: "Tests/FeatureSpaceLensTests"
    ),
  ]
)
