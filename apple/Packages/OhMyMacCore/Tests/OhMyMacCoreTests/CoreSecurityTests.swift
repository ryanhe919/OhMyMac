// 验证核心路径安全护栏、宿主命令注入防护与更新链路安全边界。

import CryptoKit
import Foundation
import Synchronization
import Testing

@testable import OhMyMacCore

/// 为安全测试提供独立隔离的离线响应拦截协议。
private final class SecurityMockURLProtocol: URLProtocol {
  static let routes = Mutex<[String: (status: Int, data: Data)]>([:])  // 按请求地址注册的隔离模拟响应表

  /// 判断当前网络请求是否命中安全测试注册的隔离路由。
  override class func canInit(with request: URLRequest) -> Bool {
    guard let key = request.url?.absoluteString else { return false }
    return routes.withLock { $0[key] != nil }
  }

  /// 返回保持原样的规范网络请求对象。
  override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

  /// 读取隔离模拟路由并向客户端推送离线响应数据。
  override func startLoading() {
    guard let url = request.url,
      let route = Self.routes.withLock({ $0[url.absoluteString] }),
      let response = HTTPURLResponse(
        url: url,
        statusCode: route.status,
        httpVersion: "HTTP/1.1",
        headerFields: nil
      )
    else {
      client?.urlProtocol(self, didFailWithError: URLError(.fileDoesNotExist))
      return
    }
    client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
    client?.urlProtocol(self, didLoad: route.data)
    client?.urlProtocolDidFinishLoading(self)
  }

  /// 响应系统停止加载回调。
  override func stopLoading() {}
}

/// 为应用内更新安全测试提供可控数据与下载模拟通道。
private final class SecurityUpdateTransport: AppUpdateTransport, @unchecked Sendable {
  private let lock = NSLock()
  private var recordedRequests: [URLRequest] = []
  private let dataHandler: @Sendable (URLRequest) throws -> (Data, HTTPURLResponse)
  private let downloadHandler:
    @Sendable (URLRequest, URL, @escaping @Sendable (Int64, Int64) -> Void) throws ->
      HTTPURLResponse

  /// 使用自定义数据与下载处理器初始化安全测试模拟通道。
  init(
    dataHandler: @escaping @Sendable (URLRequest) throws -> (Data, HTTPURLResponse),
    downloadHandler:
      @escaping @Sendable (URLRequest, URL, @escaping @Sendable (Int64, Int64) -> Void) throws ->
      HTTPURLResponse
  ) {
    self.dataHandler = dataHandler
    self.downloadHandler = downloadHandler
  }

  /// 返回按调用顺序记录的全部请求列表。
  var requests: [URLRequest] { lock.withLock { recordedRequests } }

  /// 记录数据请求并执行模拟数据响应逻辑。
  func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    lock.withLock { recordedRequests.append(request) }
    return try dataHandler(request)
  }

  /// 记录下载请求并执行模拟文件写入响应逻辑。
  func download(
    for request: URLRequest,
    to destinationURL: URL,
    onProgress: @escaping @Sendable (Int64, Int64) -> Void
  ) async throws -> HTTPURLResponse {
    lock.withLock { recordedRequests.append(request) }
    return try downloadHandler(request, destinationURL, onProgress)
  }
}

/// 描述用于构造恶意压缩包测试夹具的单个归档条目。
private struct RawZipEntry {
  let name: String
  let payload: Data
  let externalAttributes: UInt32
}

/// 构造测试专用响应对象并在地址非法时抛出错误。
private func makeSecurityHTTPResponse(url: URL, statusCode: Int = 200) throws -> HTTPURLResponse {
  guard
    let response = HTTPURLResponse(
      url: url, statusCode: statusCode, httpVersion: nil, headerFields: nil
    )
  else {
    throw URLError(.badServerResponse)
  }
  return response
}

/// 计算测试字节数据的标准十六进制摘要文本。
private func computeSHA256Hex(_ data: Data) -> String {
  SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}

/// 计算压缩包条目所需的标准循环冗余校验值。
private func computeCRC32(_ data: Data) -> UInt32 {
  var crc: UInt32 = 0xFFFF_FFFF
  for byte in data {
    crc ^= UInt32(byte)
    for _ in 0..<8 {
      let mask = UInt32(bitPattern: -Int32(crc & 1))
      crc = (crc >> 1) ^ (0xEDB8_8320 & mask)
    }
  }
  return ~crc
}

/// 按小端字节序向数据缓冲区依次追加一组无符号十六位整数。
private func appendLittleEndianUInt16s(_ values: [UInt16], to buffer: inout Data) {
  for value in values {
    var le = value.littleEndian
    withUnsafeBytes(of: &le) { buffer.append(contentsOf: $0) }
  }
}

/// 按小端字节序向数据缓冲区依次追加一组无符号三十二位整数。
private func appendLittleEndianUInt32s(_ values: [UInt32], to buffer: inout Data) {
  for value in values {
    var le = value.littleEndian
    withUnsafeBytes(of: &le) { buffer.append(contentsOf: $0) }
  }
}

/// 将指定条目列表序列化为未压缩格式的标准归档字节流。
private func buildStoredZipArchive(entries: [RawZipEntry]) -> Data {
  var body = Data()
  var central = Data()

  for entry in entries {
    let nameData = Data(entry.name.utf8)
    let crc = computeCRC32(entry.payload)
    let size = UInt32(entry.payload.count)
    let offset = UInt32(body.count)

    appendLittleEndianUInt32s([0x0403_4b50], to: &body)
    appendLittleEndianUInt16s([20, 0, 0, 0, 0], to: &body)
    appendLittleEndianUInt32s([crc, size, size], to: &body)
    appendLittleEndianUInt16s([UInt16(nameData.count), 0], to: &body)
    body.append(nameData)
    body.append(entry.payload)

    appendLittleEndianUInt32s([0x0201_4b50], to: &central)
    appendLittleEndianUInt16s([0x0314, 20, 0, 0, 0, 0], to: &central)
    appendLittleEndianUInt32s([crc, size, size], to: &central)
    appendLittleEndianUInt16s([UInt16(nameData.count), 0, 0, 0, 0], to: &central)
    appendLittleEndianUInt32s([entry.externalAttributes, offset], to: &central)
    central.append(nameData)
  }

  var archive = body
  archive.append(central)
  appendLittleEndianUInt32s([0x0605_4b50], to: &archive)
  appendLittleEndianUInt16s([0, 0, UInt16(entries.count), UInt16(entries.count)], to: &archive)
  appendLittleEndianUInt32s([UInt32(central.count), UInt32(body.count)], to: &archive)
  appendLittleEndianUInt16s([0], to: &archive)
  return archive
}

/// 覆盖路径安全护栏、命令注入拦截、应用内更新与直连更新安全的对抗测试套件。
@Suite("Security: Core, Updater & Host Guards", .serialized)
struct CoreSecurityTests {
  private static let regularFileExternalAttr: UInt32 = 0o100644 << 16  // 压缩包普通文件外部权限属性
  private static let symlinkExternalAttr: UInt32 = 0o120777 << 16  // 压缩包符号链接外部权限属性

  /// 验证核心引擎拦截路径穿越、仓库元数据、用户顶层目录与系统应用路径。
  @Test("RustOhMyMacEngine blocks traversal, .git, user top-level directories, and system apps")
  func pathGuardBlocksTraversalAndProtectedTargets() throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    let blockedPaths = [
      "/Applications/../System/Library", "/tmp/../../etc/passwd",
      "/private/tmp/sandbox/../etc/hosts", "/Applications/.", "", "   ", "relative/app.app",
      "/private/tmp/repo/.git", "/private/tmp/repo/.git/config", home,
      "\(home)/Documents", "\(home)/Desktop", "\(home)/Downloads",
      "\(home)/.ssh", "\(home)/.ssh/id_ed25519", "\(home)/Library/Keychains/login.keychain-db",
      "/System/Applications/Safari.app", "/System/Library/CoreServices/Finder.app",
      "/system/applications/Safari.app", "//System/Library", "/Applications", "/private/etc/hosts",
    ]

    for blockedPath in blockedPaths {
      #expect(throws: OhMyMacEngineError.self) {
        _ = try engine.validateRemovablePath(blockedPath)
      }
    }

    if FileManager.default.fileExists(atPath: "/Applications/Safari.app") {
      #expect(throws: OhMyMacEngineError.self) {
        _ = try engine.validateRemovablePath("/Applications/Safari.app")
      }
    }

    #expect(try engine.validateRemovablePath("/Applications/SyntheticSafeApp.app"))
    #expect(try engine.validateRemovablePath("/private/tmp/omm-safe-artifact.dmg"))
  }

  /// 验证核心引擎拦截直接或经父目录指向系统与敏感凭据目录的符号链接逃逸。
  @Test("RustOhMyMacEngine blocks temporary symlink escapes to /System and ~/.ssh")
  func pathGuardBlocksSymlinkEscapes() throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let fm = FileManager.default
    let home = fm.homeDirectoryForCurrentUser.path
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-sec-sym-\(UUID().uuidString)", isDirectory: true)
    try fm.createDirectory(at: sandbox, withIntermediateDirectories: true)
    defer { try? fm.removeItem(at: sandbox) }

    let systemLink = sandbox.appendingPathComponent("escape-system")
    let sshLink = sandbox.appendingPathComponent("escape-ssh")
    let sshKeyLink = sandbox.appendingPathComponent("escape-ssh-key")
    let parentSystemLink = sandbox.appendingPathComponent("escape-parent-system")
    try fm.createSymbolicLink(atPath: systemLink.path, withDestinationPath: "/System")
    try fm.createSymbolicLink(atPath: sshLink.path, withDestinationPath: "\(home)/.ssh")
    try fm.createSymbolicLink(
      atPath: sshKeyLink.path, withDestinationPath: "\(home)/.ssh/id_ed25519"
    )
    try fm.createSymbolicLink(atPath: parentSystemLink.path, withDestinationPath: "/System/Library")

    let escapeTargets = [
      systemLink.path, sshLink.path, sshKeyLink.path,
      parentSystemLink.appendingPathComponent("CoreServices").path,
    ]
    for target in escapeTargets {
      #expect(throws: OhMyMacEngineError.self) {
        _ = try engine.validateRemovablePath(target)
      }
    }

    let safeFile = sandbox.appendingPathComponent("safe-file.tmp")
    try Data("safe".utf8).write(to: safeFile)
    #expect(try engine.validateRemovablePath(safeFile.path))
  }

  /// 验证宿主服务拦截恶意包名注入、非允许目录参数、不安全外链并正确执行单引号转义。
  @MainActor
  @Test("MacOSHostServices blocks Brew token injection, unsafe appdir/URL, and quotes shell tokens")
  func hostServicesBlocksCommandAndTokenInjection() throws {
    let maliciousTokens = [
      "--eval=system('id')", "--HEAD", "pkg;rm -rf /", "$(id)", "`whoami`",
      "pkg|cat /etc/passwd", "pkg\nid", "pkg\rid", "pkg\0evil", "pkg name",
      "../evil", "/tmp/evil.rb", "custom.rb", "only/two", "a/b/c/d", "",
    ]

    for token in maliciousTokens {
      #expect(!MacOSHostServices.isValidBrewToken(token))
      #expect(!MacOSHostServices.openBrewUpgradeInTerminal(token: token, isCask: true))
    }

    #expect(MacOSHostServices.isValidBrewToken("ripgrep"))
    #expect(MacOSHostServices.isValidBrewToken("python@3.13"))
    #expect(MacOSHostServices.isValidBrewToken("homebrew/cask/iterm2"))

    for unsafeAppdir in ["/tmp/evil", "/System/Applications", "/Applications/../etc"] {
      #expect(
        !MacOSHostServices.openBrewUpgradeInTerminal(
          token: "iterm2", isCask: true, isAdoptCask: true, appdir: unsafeAppdir
        )
      )
    }

    let quotedSingle = MacOSHostServices.formatBrewCommandPreview(
      token: "demo-app", isCask: true, isAdoptCask: true, appdir: "/Applications/O'Brien's Apps"
    )
    #expect(quotedSingle.contains("'--appdir=/Applications/O'\\''Brien'\\''s Apps'"))

    let quotedExpansion = MacOSHostServices.formatBrewCommandPreview(
      token: "demo-app", isCask: true, isAdoptCask: true, appdir: "/Applications/$(id)`uname`$HOME"
    )
    #expect(quotedExpansion.contains("'--appdir=/Applications/$(id)`uname`$HOME'"))

    for unsafeRaw in ["http://example.test", "file:///etc/passwd", "javascript:alert(1)"] {
      let unsafeURL = try #require(URL(string: unsafeRaw))
      #expect(!MacOSHostServices.openExternalURL(unsafeURL))
    }
  }

  /// 验证应用内更新客户端拦截非法仓库、本地文件协议与摘要篡改并自动清理受损文件。
  @Test("GitHubReleaseClient rejects injected repos, file:// downloads, and tampered SHA-256")
  func inAppUpdaterBlocksInjectionTamperingAndCleansTaintedFile() async throws {
    let probeTransport = SecurityUpdateTransport(
      dataHandler: { request in
        guard let url = request.url else { throw URLError(.badURL) }
        return (Data("[]".utf8), try makeSecurityHTTPResponse(url: url))
      },
      downloadHandler: { request, _, _ in
        guard let url = request.url else { throw URLError(.badURL) }
        return try makeSecurityHTTPResponse(url: url)
      }
    )

    for badRepo in ["http://evil.test/repo", "file:///etc/passwd", "../../etc", "a/b/c", ""] {
      let badClient = GitHubReleaseClient(repository: badRepo, transport: probeTransport)
      await #expect(throws: AppUpdateError.invalidRepository(badRepo)) {
        _ = try await badClient.fetchLatestRelease(includePrereleases: false)
      }
    }
    #expect(probeTransport.requests.isEmpty)

    #expect(UpdateCheckService.validatedHTTPSURL("http://evil.test/app.dmg") == nil)
    #expect(UpdateCheckService.validatedHTTPSURL("file:///etc/passwd") == nil)
    #expect(UpdateCheckService.validatedHTTPSURL("https://github.com/ryanhe919/OhMyMac") != nil)

    try await verifyLocalFileSchemeAndTamperCleanup()
  }

  /// 验证直连更新服务净化路径穿越文件名并在缺失签名或不安全协议时严格失败关闭。
  @Test("SparkleUpdaterService sanitizes traversal filenames and enforces fail-closed signatures")
  func sparkleSanitizesFilenamesAndFailsClosed() async throws {
    let traversalSafe = SparkleUpdaterService.sanitizeArchiveFilename(
      "../../etc/passwd", fallback: "update.zip"
    )
    #expect(traversalSafe == "update.zip")
    #expect(!traversalSafe.contains("/") && !traversalSafe.contains(".."))

    let fallbackSafe = SparkleUpdaterService.sanitizeArchiveFilename(
      "../../etc/passwd", fallback: "../../etc/shadow"
    )
    #expect(fallbackSafe == "passwd" && !fallbackSafe.contains("/") && !fallbackSafe.contains(".."))
    #expect(
      SparkleUpdaterService.sanitizeArchiveFilename("..\\..\\evil.zip", fallback: "update.zip")
        == "evil.zip"
    )
    #expect(
      SparkleUpdaterService.sanitizeArchiveFilename("bad\0name.zip", fallback: "update.zip")
        == "update.zip"
    )

    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-sec-sparkle-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: sandbox, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let pubKeyB64 = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
      .base64EncodedString()
    let appURL = sandbox.appendingPathComponent("GuardApp.app", isDirectory: true)
    try Self.createMinimalBundle(
      at: appURL, bundleID: "dev.ohmymac.guardapp", version: "1.0.0", publicEDKey: pubKeyB64
    )
    let engine = try RustOhMyMacEngine(inMemory: true)
    let updater = SparkleUpdaterService(sessionConfiguration: Self.makeSecuritySessionConfig())
    let signedItem = Self.makeAppItem(
      appURL: appURL, bundleID: "dev.ohmymac.guardapp", key: pubKeyB64)
    let unsignedItem = Self.makeAppItem(appURL: appURL, bundleID: "dev.ohmymac.guardapp", key: nil)

    let blockedCases: [(SoftwareItem, String, String?)] = [
      (signedItem, "https://security.test/\(UUID().uuidString).zip", nil),
      (signedItem, "file:///etc/passwd", "AAAA"),
      (unsignedItem, "http://security.test/\(UUID().uuidString).zip", nil),
    ]
    for (idx, entry) in blockedCases.enumerated() {
      let url = try #require(URL(string: entry.1))
      let ok = await updater.updateApp(
        SparkleUpdateRequest(
          operationID: "op-sec-block-\(idx)",
          item: entry.0,
          latestVersion: "2.0.0",
          downloadURL: url,
          edSignature: entry.2
        ),
        engine: engine,
        onLog: { _ in }
      )
      #expect(!ok)
    }
  }

  /// 验证直连更新拒绝包含路径穿越与符号链接逃逸条目的恶意压缩包且不污染目标目录。
  @Test("SparkleUpdaterService blocks ZipSlip and symlink-escape archive without target pollution")
  func sparkleRejectsZipSlipArchiveWithoutPollutingTarget() async throws {
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-sec-zipslip-\(UUID().uuidString)", isDirectory: true)
    let targetDir = sandbox.appendingPathComponent("apps", isDirectory: true)
    try FileManager.default.createDirectory(at: targetDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let key = Curve25519.Signing.PrivateKey()
    let pubKeyB64 = key.publicKey.rawRepresentation.base64EncodedString()
    let appURL = targetDir.appendingPathComponent("SafeTarget.app", isDirectory: true)
    try Self.createMinimalBundle(
      at: appURL, bundleID: "dev.ohmymac.safetarget", version: "1.0.0", publicEDKey: pubKeyB64
    )

    let markerName = "zipslip-escaped-\(UUID().uuidString).txt"
    let maliciousZip = buildStoredZipArchive(entries: [
      RawZipEntry(
        name: "../../\(markerName)",
        payload: Data("escaped".utf8),
        externalAttributes: Self.regularFileExternalAttr
      ),
      RawZipEntry(
        name: "SafeTarget.app",
        payload: Data("/System/Applications/Safari.app".utf8),
        externalAttributes: Self.symlinkExternalAttr
      ),
    ])
    let sigB64 = try key.signature(for: maliciousZip).base64EncodedString()

    let endpoint = "https://security.test/zipslip-\(UUID().uuidString).zip"
    let downloadURL = try #require(URL(string: endpoint))
    SecurityMockURLProtocol.routes.withLock { $0[endpoint] = (200, maliciousZip) }
    defer { SecurityMockURLProtocol.routes.withLock { _ = $0.removeValue(forKey: endpoint) } }

    let item = Self.makeAppItem(appURL: appURL, bundleID: "dev.ohmymac.safetarget", key: pubKeyB64)
    let updater = SparkleUpdaterService(sessionConfiguration: Self.makeSecuritySessionConfig())
    let ok = await updater.updateApp(
      SparkleUpdateRequest(
        operationID: "op-sec-zipslip",
        item: item,
        latestVersion: "2.0.0",
        downloadURL: downloadURL,
        edSignature: sigB64,
        expectedLength: UInt64(maliciousZip.count)
      ),
      engine: try RustOhMyMacEngine(inMemory: true),
      onLog: { _ in }
    )

    #expect(!ok)
    #expect(
      SparkleUpdaterService.readInfoPlistString(at: appURL, key: "CFBundleShortVersionString")
        == "1.0.0"
    )
    #expect(
      !FileManager.default.fileExists(atPath: sandbox.appendingPathComponent(markerName).path))
    #expect(
      !FileManager.default.fileExists(atPath: targetDir.appendingPathComponent(markerName).path))
    #expect(
      try FileManager.default.contentsOfDirectory(atPath: targetDir.path) == ["SafeTarget.app"])
  }

  /// 验证本地文件协议下载拦截以及摘要篡改后自动清理被污染安装包的完整链路。
  private func verifyLocalFileSchemeAndTamperCleanup() async throws {
    let tempDir = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-sec-updater-\(UUID().uuidString)", isDirectory: true)
    let downloadsDir = tempDir.appendingPathComponent("downloads", isDirectory: true)
    try FileManager.default.createDirectory(at: downloadsDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let localSource = tempDir.appendingPathComponent("local-secret.dmg")
    try Data("local-file-content".utf8).write(to: localSource)
    let htmlURL = try #require(URL(string: "https://github.com/ryanhe919/OhMyMac/releases/v0.9.0"))
    let httpURL = try #require(URL(string: "http://evil.test/OhMyMac-0.9.0-arm64.dmg"))
    let blockingTransport = SecurityUpdateTransport(
      dataHandler: { _ in throw URLError(.cancelled) },
      downloadHandler: { _, _, _ in throw URLError(.cancelled) }
    )
    let strictClient = GitHubReleaseClient(transport: blockingTransport)
    let blockedAssets: [(String, URL)] = [
      ("OhMyMac-0.9.0-arm64.dmg", localSource),
      ("OhMyMac-0.9.0-arm64.dmg", httpURL),
      ("../../evil.dmg", htmlURL),
    ]
    for (assetName, assetURL) in blockedAssets {
      let release = Self.makeSingleAssetRelease(
        name: assetName, downloadURL: assetURL, htmlURL: htmlURL
      )
      await #expect(throws: AppUpdateError.self) {
        _ = try await strictClient.downloadInstaller(
          for: release, to: downloadsDir, onProgress: { _, _ in })
      }
    }
    #expect(blockingTransport.requests.isEmpty)
    let blockedDest = downloadsDir.appendingPathComponent("OhMyMac-0.9.0-arm64.dmg")
    #expect(!FileManager.default.fileExists(atPath: blockedDest.path))

    let authenticData = Data("authentic-ohmymac-dmg-payload".utf8)
    let tamperedData = Data("tampered-ohmymac-dmg-payload!".utf8)
    let expectedHash = computeSHA256Hex(authenticData)
    let actualHash = computeSHA256Hex(tamperedData)
    let checksumBody = "\(expectedHash)  OhMyMac-0.2.0-arm64.dmg\n"

    let tamperTransport = SecurityUpdateTransport(
      dataHandler: { request in
        guard let url = request.url else { throw URLError(.badURL) }
        return (Data(checksumBody.utf8), try makeSecurityHTTPResponse(url: url))
      },
      downloadHandler: { request, destinationURL, onProgress in
        try FileManager.default.createDirectory(
          at: destinationURL.deletingLastPathComponent(), withIntermediateDirectories: true
        )
        try tamperedData.write(to: destinationURL)
        onProgress(Int64(tamperedData.count), Int64(tamperedData.count))
        guard let url = request.url else { throw URLError(.badURL) }
        return try makeSecurityHTTPResponse(url: url)
      }
    )

    let tamperClient = GitHubReleaseClient(transport: tamperTransport)
    await #expect(
      throws: AppUpdateError.checksumMismatch(expected: expectedHash, actual: actualHash)
    ) {
      _ = try await tamperClient.downloadInstaller(
        for: AppUpdateManager.sampleAvailableRelease, to: downloadsDir, onProgress: { _, _ in }
      )
    }
    #expect(try FileManager.default.contentsOfDirectory(atPath: downloadsDir.path).isEmpty)
  }

  /// 构造单资产发布模型以验证协议与文件名边界校验。
  private static func makeSingleAssetRelease(
    name: String,
    downloadURL: URL,
    htmlURL: URL
  ) -> UpdateReleaseInfo {
    UpdateReleaseInfo(
      tagName: "v0.9.0",
      version: SemanticVersion(major: 0, minor: 9, patch: 0),
      title: "Security Asset Test",
      releaseNotes: "",
      publishedAt: nil,
      htmlURL: htmlURL,
      isPrerelease: false,
      dmgAsset: UpdateReleaseAsset(
        id: 1, name: name, downloadURL: downloadURL,
        sizeBytes: 18, contentType: "application/octet-stream"
      ),
      sha256Asset: nil
    )
  }

  /// 创建挂载隔离模拟协议的临时网络会话配置。
  private static func makeSecuritySessionConfig() -> URLSessionConfiguration {
    let cfg = URLSessionConfiguration.ephemeral
    cfg.protocolClasses = [SecurityMockURLProtocol.self]
    return cfg
  }

  /// 构造供直连更新安全测试使用的模拟独立应用软件条目。
  private static func makeAppItem(
    appURL: URL,
    bundleID: String,
    key: String?
  ) -> SoftwareItem {
    SoftwareItem(
      id: "app:\(appURL.path)",
      name: appURL.deletingPathExtension().lastPathComponent,
      bundleID: bundleID,
      version: "1.0.0",
      source: .appBundle,
      installPath: appURL.path,
      sparklePublicEDKey: key
    )
  }

  /// 在指定路径写入包含基础属性列表元数据的模拟应用包。
  private static func createMinimalBundle(
    at appURL: URL,
    bundleID: String,
    version: String,
    publicEDKey: String?
  ) throws {
    let contents = appURL.appendingPathComponent("Contents", isDirectory: true)
    try FileManager.default.createDirectory(at: contents, withIntermediateDirectories: true)
    var plist: [String: Any] = [
      "CFBundleName": appURL.deletingPathExtension().lastPathComponent,
      "CFBundleIdentifier": bundleID,
      "CFBundleShortVersionString": version,
      "CFBundleVersion": version,
    ]
    if let publicEDKey {
      plist["SUPublicEDKey"] = publicEDKey
    }
    let data = try PropertyListSerialization.data(
      fromPropertyList: plist, format: .xml, options: 0
    )
    try data.write(to: contents.appendingPathComponent("Info.plist"))
  }
}
