// swift-tools-version: 6.0

import PackageDescription

let package = Package(
  name: "FeatureSmartCare",
  platforms: [
    .macOS(.v15)
  ],
  products: [
    .library(name: "FeatureSmartCare", targets: ["FeatureSmartCare"])
  ],
  dependencies: [
    .package(path: "../OhMyMacCore"),
    .package(path: "../OhMyMacUI"),
  ],
  targets: [
    .target(
      name: "FeatureSmartCare",
      dependencies: ["OhMyMacCore", "OhMyMacUI"],
      path: "Sources/FeatureSmartCare"
    ),
    .testTarget(
      name: "FeatureSmartCareTests",
      dependencies: ["FeatureSmartCare", "OhMyMacCore", "OhMyMacUI"],
      path: "Tests/FeatureSmartCareTests"
    ),
  ]
)
