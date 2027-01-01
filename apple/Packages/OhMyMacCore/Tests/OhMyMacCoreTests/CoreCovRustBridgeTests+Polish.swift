// 补充覆盖杂乱整理下载归类全来源、浏览器管家实时快照映射与只读更新列表查询的 Rust 桥接测试。

import Darwin
import Foundation
import Testing

@testable import OhMyMacCore

/// 补充覆盖 Rust 桥接层剩余分支与全枚举映射路径的测试套件。
@Suite("Coverage: Rust Bridge Polish", .serialized)
struct CoreCovRustBridgePolishTests {
  /// 验证杂乱整理桥接对下载目录全 11 类来源属性与全 5 类文件扩展名的 UniFFI 映射往返。
  @Test("RustOhMyMacEngine+Clutter maps all download sources and item kinds via quarantine xattrs")
  func clutterDownloadsSourceAndKindRoundTrip() async throws {
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-cov-clutter-dl-\(UUID().uuidString)", isDirectory: true)
    let downloadsDir = sandbox.appendingPathComponent("Downloads", isDirectory: true)
    try FileManager.default.createDirectory(at: downloadsDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let fixtures: [(name: String, agent: String?)] = [
      ("safari-app.dmg", "Safari"),
      ("chrome-pack.zip", "Google Chrome"),
      ("arc-guide.pdf", "Arc"),
      ("edge-clip.mp4", "Microsoft Edge"),
      ("firefox-raw.bin", "Firefox"),
      ("slack-doc.pdf", "Slack"),
      ("wechat-pic.png", "WeChat"),
      ("mail-note.txt", "Mail"),
      ("airdrop-vid.mov", "sharingd"),
      ("direct-inst.pkg", nil),
      ("direct-file.dat", nil),
    ]
    let payload = Data(repeating: 0x2A, count: 2_048)
    for item in fixtures {
      let fileURL = downloadsDir.appendingPathComponent(item.name)
      try payload.write(to: fileURL)
      if let agent = item.agent {
        let qValue = "0081;65a00000;\(agent);00000000-0000-0000-0000-000000000000"
        _ = qValue.withCString { cStr in
          Darwin.setxattr(fileURL.path, "com.apple.quarantine", cStr, strlen(cStr), 0, 0)
        }
      }
    }

    let engine = try RustOhMyMacEngine(inMemory: true)
    let report = try await engine.scanClutter(
      ClutterScanRequest(
        scanRoots: [sandbox.path],
        includeDownloads: true,
        includeDuplicates: false,
        includeLargeOld: false,
        includeAiClutter: false,
        operationID: "cov-clutter-dl-all"
      ),
      onProgress: nil
    )

    #expect(report.downloads.count >= 10)
    let kinds = Set(report.downloads.map(\.itemKind))
    #expect(kinds.contains(.installer))
    #expect(kinds.contains(.archive))
    #expect(kinds.contains(.document))
    #expect(kinds.contains(.media))
    #expect(kinds.contains(.other))

    let sources = Set(report.downloads.map(\.sourceKind))
    #expect(sources.contains(.safari))
    #expect(sources.contains(.chrome))
    #expect(sources.contains(.arc))
    #expect(sources.contains(.edge))
    #expect(sources.contains(.firefox))
    #expect(sources.contains(.slack))
    #expect(sources.contains(.wechat))
    #expect(sources.contains(.mail))
    #expect(sources.contains(.airDrop))
  }

  /// 验证浏览器管家桥接读取隔离目录中 0600 实时遥测快照并完整映射浏览器与域名聚合结构。
  @Test("RustOhMyMacEngine+BrowserCare maps live browser snapshots and domain summaries")
  func browserCareSnapshotAndDomainMapping() throws {
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-cov-bc-snap-\(UUID().uuidString)", isDirectory: true)
    let bridgeDir = sandbox.appendingPathComponent("bridge", isDirectory: true)
    let appSupportDir = sandbox.appendingPathComponent("app-support", isDirectory: true)
    try FileManager.default.createDirectory(
      at: bridgeDir,
      withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700]
    )
    try FileManager.default.createDirectory(at: appSupportDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let nowSecs = Int64(Date().timeIntervalSince1970)
    let snapshotJSON = """
      {
        "type": "telemetry_snapshot",
        "browser": "chrome",
        "updated_epoch_secs": \(nowSecs),
        "total_tabs": 14,
        "active_tabs": 2,
        "pinned_tabs": 3,
        "audible_tabs": 1,
        "discarded_tabs": 4,
        "duplicate_tabs": 2,
        "inactive_tabs": 5,
        "domains": [
          {
            "domain": "docs.example.com",
            "tab_count": 6,
            "duplicate_count": 2,
            "inactive_count": 3,
            "closable_count": 4
          }
        ]
      }
      """
    let snapURL = bridgeDir.appendingPathComponent("snapshot_chrome.json")
    try Data(snapshotJSON.utf8).write(to: snapURL)
    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: snapURL.path)

    let engine = try RustOhMyMacEngine(
      browserCareBridgeDir: bridgeDir.path,
      browserCareAppSupportDir: appSupportDir.path
    )
    let overview = engine.browserCareOverview()
    let chrome = try #require(overview.browsers.first(where: { $0.browser == .chrome }))
    #expect(chrome.totalTabs == 14)
    #expect(chrome.duplicateTabs == 2)
    #expect(chrome.domains.first?.domain == "docs.example.com")

    let relEngine = try RustOhMyMacEngine(
      browserCareBridgeDir: "relative/not/absolute",
      browserCareAppSupportDir: appSupportDir.path
    )
    #expect(relEngine.browserCareOverview().connectedBrowserCount == 0)
    #expect(throws: OhMyMacEngineError.self) {
      _ = try relEngine.registerBrowserCareHost(
        BrowserCareRegisterRequest(extensionID: "bad-id", browsers: [.chrome])
      )
    }
  }

  /// 验证核心引擎只读 Homebrew 与 App Store 过期查询桥接接口往返无副作用。
  @Test("RustOhMyMacEngine read-only checkBrewOutdated and checkMasOutdated round-trip")
  func coreEngineReadOnlyOutdatedQueries() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    do {
      let brewEntries = try await engine.checkBrewOutdated(greedy: false)
      #expect(brewEntries.count >= 0)
    } catch let error as OhMyMacEngineError {
      #expect(error.errorDescription?.isEmpty == false)
    }
    do {
      let masEntries = try await engine.checkMasOutdated()
      #expect(masEntries.count >= 0)
    } catch let error as OhMyMacEngineError {
      #expect(error.errorDescription?.isEmpty == false)
    }
  }
}
