// 验证 Sparkle 直连更新的签名校验、端到端原子替换与安全失败关闭策略。

import CryptoKit
import Foundation
import Synchronization
import Testing

@testable import OhMyMacCore

/// 覆盖 Sparkle 安装包签名核验、解包替换与安全边界的测试套件。
@Suite("Sparkle Direct Updater", .serialized)
struct SparkleUpdaterTests {
  /// 验证 Ed25519 数字签名校验通过真实归档并拒绝任何字节篡改。
  @Test("SparkleUpdaterService verifies Ed25519 signatures and rejects tampered archives")
  func sparkleEd25519VerificationAndTamperRejection() throws {
    let tmpDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-ed25519-test-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let archiveURL = tmpDir.appendingPathComponent("sample.zip")
    let payload = Data("authentic sparkle zip payload 2026".utf8)
    try payload.write(to: archiveURL)

    let privateKey = Curve25519.Signing.PrivateKey()
    let pubKeyB64 = privateKey.publicKey.rawRepresentation.base64EncodedString()
    let sigB64 = try privateKey.signature(for: payload).base64EncodedString()

    #expect(
      try SparkleUpdaterService.verifyEd25519Signature(
        fileURL: archiveURL,
        base64PublicKey: pubKeyB64,
        base64Signature: sigB64
      ) == true)

    let tamperedURL = tmpDir.appendingPathComponent("tampered.zip")
    try Data("authentic sparkle zip payload 2027".utf8).write(to: tamperedURL)
    #expect(
      try SparkleUpdaterService.verifyEd25519Signature(
        fileURL: tamperedURL,
        base64PublicKey: pubKeyB64,
        base64Signature: sigB64
      ) == false)
  }

  /// 验证直连更新完成离线下载、签名核验、压缩包解压与同卷原子替换全链路。
  @Test(
    "SparkleUpdaterService performs end-to-end download, Ed25519 verify, zip extract, and atomic replacement"
  )
  func sparkleEndToEndLocalZipUpdate() async throws {
    let tmpDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-sparkle-e2e-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let privateKey = Curve25519.Signing.PrivateKey()
    let pubKeyB64 = privateKey.publicKey.rawRepresentation.base64EncodedString()

    let installedApp = tmpDir.appendingPathComponent("DemoTool.app", isDirectory: true)
    try createMinimalAppBundle(
      at: installedApp, bundleID: "dev.ohmymac.demotool", version: "1.0.0", pubEDKey: pubKeyB64)

    let buildRoot = tmpDir.appendingPathComponent("build-v12", isDirectory: true)
    let newApp = buildRoot.appendingPathComponent("DemoTool.app", isDirectory: true)
    try createMinimalAppBundle(
      at: newApp, bundleID: "dev.ohmymac.demotool", version: "1.2.0", pubEDKey: pubKeyB64)

    let zipURL = tmpDir.appendingPathComponent("DemoTool-1.2.0.zip")
    let ditto = Process()
    ditto.executableURL = URL(fileURLWithPath: "/usr/bin/ditto")
    ditto.arguments = ["-c", "-k", "--keepParent", newApp.path, zipURL.path]
    try ditto.run()
    ditto.waitUntilExit()
    #expect(ditto.terminationStatus == 0)

    let zipData = try Data(contentsOf: zipURL)
    let sigB64 = try privateKey.signature(for: zipData).base64EncodedString()

    let downloadEndpoint = "https://example.test/demotool/DemoTool-1.2.0.zip"
    let downloadURL = try #require(URL(string: downloadEndpoint))
    MockUpdaterURLProtocol.routes.withLock {
      $0[downloadEndpoint] = (200, zipData)
    }
    let cfg = URLSessionConfiguration.ephemeral
    cfg.protocolClasses = [MockUpdaterURLProtocol.self]

    let updater = SparkleUpdaterService(sessionConfiguration: cfg)
    let item = SoftwareItem(
      id: "app:\(installedApp.path)",
      name: "DemoTool",
      bundleID: "dev.ohmymac.demotool",
      version: "1.0.0",
      bundleVersion: "100",
      source: .appBundle,
      installPath: installedApp.path,
      sparkleFeedURL: "https://example.test/demotool/appcast.xml",
      sparklePublicEDKey: pubKeyB64
    )
    let engine = MockOhMyMacEngine(items: [item], simulatedDelayMs: 0, outdated: [])
    let request = SparkleUpdateRequest(
      operationID: "op-e2e-sparkle",
      item: item,
      latestVersion: "1.2.0",
      downloadURL: downloadURL,
      edSignature: sigB64,
      expectedLength: UInt64(zipData.count),
      minimumSystemVersion: "12.0"
    )

    let recordedLogs = Mutex<[OperationLogEvent]>([])
    let ok = await updater.updateApp(
      request,
      engine: engine,
      onLog: { evt in recordedLogs.withLock { $0.append(evt) } }
    )

    #expect(ok == true)
    #expect(
      SparkleUpdaterService.readInfoPlistString(at: installedApp, key: "CFBundleShortVersionString")
        == "1.2.0")
    let logs = recordedLogs.withLock { $0 }
    #expect(logs.contains { $0.line.contains("Ed25519 签名校验通过") })
    #expect(logs.last?.succeeded == true)
  }

  /// 验证归档文件名安全净化以及声明公钥却缺失签名时的失败关闭保护。
  @Test(
    "SparkleUpdaterService sanitizes filenames and fails closed when SUPublicEDKey exists without edSignature"
  )
  func sparkleSecurityFailClosed() async throws {
    #expect(
      SparkleUpdaterService.sanitizeArchiveFilename("..", fallback: "update.archive")
        == "update.archive")
    #expect(
      SparkleUpdaterService.sanitizeArchiveFilename("-malicious.zip", fallback: "update.archive")
        == "update.archive")
    #expect(
      SparkleUpdaterService.sanitizeArchiveFilename(
        "App/../../evil.zip", fallback: "update.archive") == "evil.zip")
    #expect(
      SparkleUpdaterService.sanitizeArchiveFilename("Good-1.2.zip", fallback: "update.archive")
        == "Good-1.2.zip")

    let tmpDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-sparkle-failclosed-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let privateKey = Curve25519.Signing.PrivateKey()
    let pubKeyB64 = privateKey.publicKey.rawRepresentation.base64EncodedString()
    let installedApp = tmpDir.appendingPathComponent("LockedApp.app", isDirectory: true)
    try createMinimalAppBundle(
      at: installedApp, bundleID: "dev.ohmymac.locked", version: "1.0.0", pubEDKey: pubKeyB64)

    let downloadEndpoint = "https://example.test/locked/LockedApp-2.0.zip"
    let downloadURL = try #require(URL(string: downloadEndpoint))
    MockUpdaterURLProtocol.routes.withLock { $0[downloadEndpoint] = (200, Data("unsigned".utf8)) }
    let cfg = URLSessionConfiguration.ephemeral
    cfg.protocolClasses = [MockUpdaterURLProtocol.self]

    let updater = SparkleUpdaterService(sessionConfiguration: cfg)
    let item = SoftwareItem(
      id: "app:\(installedApp.path)",
      name: "LockedApp",
      bundleID: "dev.ohmymac.locked",
      version: "1.0.0",
      source: .appBundle,
      installPath: installedApp.path,
      sparklePublicEDKey: pubKeyB64
    )
    let request = SparkleUpdateRequest(
      operationID: "op-fail-closed",
      item: item,
      latestVersion: "2.0.0",
      downloadURL: downloadURL
    )
    let ok = await updater.updateApp(
      request,
      engine: MockOhMyMacEngine(items: [item], simulatedDelayMs: 0),
      onLog: { _ in }
    )
    #expect(ok == false)
  }

  /// 验证 Sparkle 订阅描述的 HTML 转 Markdown 保留标题列表与安全链接并剥离脚本标签。
  @Test("SparkleXMLParser converts HTML descriptions to structured Markdown and strips scripts")
  func sparkleHTMLDescriptionToMarkdown() {
    let html = """
      <style>body { color: red; }</style>
      <script>alert('xss')</script>
      <h3>What's New</h3>
      <ul>
        <li>Fixed <code>metal_cache</code> crash &amp; improved speed</li>
        <li>See <a href="https://example.com/notes">release guide</a> and <a href="javascript:evil()">bad</a></li>
      </ul>
      <p><strong>Recommended</strong> for all users.</p>
      """
    let converted = UpdateCheckService.SparkleXMLParser.convertHTMLToMarkdown(html)
    #expect(!converted.contains("alert"))
    #expect(!converted.contains("color: red"))
    #expect(converted.contains("### What's New"))
    #expect(converted.contains("- Fixed `metal_cache` crash & improved speed"))
    #expect(converted.contains("[release guide](https://example.com/notes)"))
    #expect(!converted.contains("javascript:"))
    #expect(converted.contains("**Recommended** for all users."))

    let plainMarkdown = "### Highlights\n- Item 1\n  - Nested item"
    #expect(
      UpdateCheckService.SparkleXMLParser.convertHTMLToMarkdown(plainMarkdown) == plainMarkdown)
  }

  /// 在临时目录构造含最小属性列表元数据的模拟应用包用于测试。
  private func createMinimalAppBundle(
    at appURL: URL,
    bundleID: String,
    version: String,
    pubEDKey: String
  ) throws {
    let contents = appURL.appendingPathComponent("Contents", isDirectory: true)
    try FileManager.default.createDirectory(at: contents, withIntermediateDirectories: true)
    let plist: [String: Any] = [
      "CFBundleName": "DemoTool",
      "CFBundleIdentifier": bundleID,
      "CFBundleShortVersionString": version,
      "CFBundleVersion": version,
      "SUPublicEDKey": pubEDKey,
    ]
    let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
    try data.write(to: contents.appendingPathComponent("Info.plist"))
  }
}
