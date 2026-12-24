// 验证本地索引元数据在缺失字段补全与已有字段保护时的合并行为。

import Foundation
import Testing

@testable import OhMyMacCore

/// 覆盖应用元数据本地索引兜底补全逻辑的测试套件。
@Suite("Local metadata fallback")
struct IndexedApplicationTests {
  let attributes: [String: Any] = [
    "kMDItemCFBundleIdentifier": "example.indexed",
    "kMDItemVersion": "1.2.3",
    "kMDItemExecutableArchitectures": ["arm64", "x86_64"],
    "kMDItemPhysicalSize": NSNumber(value: 65_536),
  ]

  /// 验证仅在字段缺失时从索引属性补全版本、标识、架构与磁盘体积。
  @Test("Only missing fields use the index, including physical size and universal binaries")
  func enrich() {
    let item = SoftwareItem(
      id: "app", name: "Example", source: .appBundle, installPath: "/Example.app")
    let full = item.fillingMissingFields(from: attributes)
    #expect(full.version == "1.2.3")
    #expect(full.bundleID == "example.indexed")
    #expect(full.architecture == .universal)
    #expect(full.diskBytes == 65_536)
    #expect(item.fillingMissingFields(from: [:]) == item)
    #expect(item.fillingMissingFields(from: ["kMDItemPhysicalSize": -1]).diskBytes == nil)
  }

  /// 验证已有引擎扫描结果、保护标记与零体积值不会被索引元数据覆盖。
  @Test("Do not overwrite engine results, protection or known zero sizes")
  func preserve() {
    let item = SoftwareItem(
      id: "a", name: "Example", bundleID: "example.app",
      version: "2", source: .system, installPath: "/System/Example.app",
      architecture: .appleSilicon, diskBytes: 0, isProtected: true,
      codeSignStatus: .signedValid, signingTeamID: "TEAM42",
      notarizationStatus: .systemBuiltIn, isLegacy32Bit: true)
    let enriched = item.fillingMissingFields(from: attributes)
    #expect(enriched == item)
    #expect(enriched.codeSignStatus == .signedValid)
    #expect(enriched.signingTeamID == "TEAM42")
    #expect(enriched.notarizationStatus == .systemBuiltIn)
    #expect(enriched.isLegacy32Bit)
  }
}
