// swift-tools-version: 6.0

import PackageDescription

let package = Package(
  name: "OhMyMacCore",
  defaultLocalization: "zh-Hans",
  platforms: [
    .macOS(.v15)
  ],
  products: [
    .library(name: "OhMyMacCore", targets: ["OhMyMacCore"])
  ],
  targets: [
    .binaryTarget(
      name: "OhMyMacCoreFFI",
      path: "Frameworks/OhMyMacCoreFFI.xcframework"
    ),
    .target(
      name: "OhMyMacCoreBindings",
      dependencies: ["OhMyMacCoreFFI"],
      path: "Generated"
    ),
    .target(
      name: "OhMyMacCore",
      dependencies: ["OhMyMacCoreBindings"],
      path: "Sources/OhMyMacCore",
      resources: [.process("Resources")],
      linkerSettings: [.linkedLibrary("bsm")]
    ),
    .testTarget(
      name: "OhMyMacCoreTests",
      dependencies: ["OhMyMacCore"],
      path: "Tests/OhMyMacCoreTests"
    ),
  ]
)
