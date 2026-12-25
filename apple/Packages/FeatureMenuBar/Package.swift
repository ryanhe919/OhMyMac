// swift-tools-version: 6.0

import PackageDescription

let package = Package(
  name: "FeatureMenuBar",
  platforms: [
    .macOS(.v15)
  ],
  products: [
    .library(name: "FeatureMenuBar", targets: ["FeatureMenuBar"])
  ],
  dependencies: [
    .package(path: "../OhMyMacCore"),
    .package(path: "../OhMyMacUI"),
  ],
  targets: [
    .target(
      name: "FeatureMenuBar",
      dependencies: ["OhMyMacCore", "OhMyMacUI"],
      path: "Sources/FeatureMenuBar"
    ),
    .testTarget(
      name: "FeatureMenuBarTests",
      dependencies: ["FeatureMenuBar", "OhMyMacCore", "OhMyMacUI"],
      path: "Tests/FeatureMenuBarTests"
    ),
  ]
)
