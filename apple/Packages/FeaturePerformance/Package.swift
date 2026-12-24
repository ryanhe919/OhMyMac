// swift-tools-version: 6.0

import PackageDescription

let package = Package(
  name: "FeaturePerformance",
  platforms: [
    .macOS(.v15)
  ],
  products: [
    .library(name: "FeaturePerformance", targets: ["FeaturePerformance"])
  ],
  dependencies: [
    .package(path: "../OhMyMacCore"),
    .package(path: "../OhMyMacUI"),
  ],
  targets: [
    .target(
      name: "FeaturePerformance",
      dependencies: ["OhMyMacCore", "OhMyMacUI"],
      path: "Sources/FeaturePerformance"
    ),
    .testTarget(
      name: "FeaturePerformanceTests",
      dependencies: ["FeaturePerformance", "OhMyMacCore", "OhMyMacUI"],
      path: "Tests/FeaturePerformanceTests"
    ),
  ]
)
