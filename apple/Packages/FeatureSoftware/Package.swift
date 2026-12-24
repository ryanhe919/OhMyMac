// swift-tools-version: 6.0

import PackageDescription

let package = Package(
  name: "FeatureSoftware",
  platforms: [
    .macOS(.v15)
  ],
  products: [
    .library(name: "FeatureSoftware", targets: ["FeatureSoftware"])
  ],
  dependencies: [
    .package(path: "../OhMyMacCore"),
    .package(path: "../OhMyMacUI"),
  ],
  targets: [
    .target(
      name: "FeatureSoftware",
      dependencies: ["OhMyMacCore", "OhMyMacUI"],
      path: "Sources/FeatureSoftware"
    ),
    .testTarget(
      name: "FeatureSoftwareTests",
      dependencies: ["FeatureSoftware", "OhMyMacCore", "OhMyMacUI"],
      path: "Tests/FeatureSoftwareTests"
    ),
  ]
)
