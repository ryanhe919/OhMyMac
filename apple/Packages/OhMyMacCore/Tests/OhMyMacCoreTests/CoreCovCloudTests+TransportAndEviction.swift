// 覆盖 CloudHTTPTransport、CloudOAuthLoopbackListener、PKCE、RemoteCloudAPIClient 与 ICloudEvictionService 边界测试。

import Darwin
import Foundation
import Testing

@testable import OhMyMacCore

/// 保护云盘边缘测试 URLProtocol 静态桩状态的线程安全容器。
private final class CloudEdgeProtocolState: @unchecked Sendable {
  let lock = NSLock()
  var mode: CloudEdgeURLProtocol.Mode = .nonHTTP
}

/// 独立模拟非 HTTP 响应、超长 Content-Length、网络失败与挂起取消的 URLProtocol 替身。
private final class CloudEdgeURLProtocol: URLProtocol {
  private static let state = CloudEdgeProtocolState()  // 保护静态测试模式状态的线程安全容器

  /// 描述单次云盘传输边缘测试模拟的网络行为。
  enum Mode: Sendable {
    case nonHTTP
    case oversizedContentLength
    case redirectWithoutLocation
    case networkTimeout
    case hangUntilStopped
  }

  /// 设置当前测试用例期望触发的传输模拟模式。
  static func setMode(_ mode: Mode) {
    state.lock.withLock { state.mode = mode }
  }

  /// 拦截当前隔离会话中的全部测试请求。
  override class func canInit(with request: URLRequest) -> Bool { true }

  /// 原样返回规范化请求。
  override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

  /// 按预设模式向 URLSession 派发边界响应或挂起等待取消。
  override func startLoading() {
    guard let url = request.url else {
      client?.urlProtocol(self, didFailWithError: URLError(.badURL))
      return
    }
    let mode = Self.state.lock.withLock { Self.state.mode }
    switch mode {
    case .nonHTTP:
      let resp = URLResponse(
        url: url, mimeType: "text/plain", expectedContentLength: 0, textEncodingName: nil
      )
      client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
      client?.urlProtocolDidFinishLoading(self)
    case .oversizedContentLength:
      if let http = HTTPURLResponse(
        url: url,
        statusCode: 200,
        httpVersion: "HTTP/1.1",
        headerFields: ["Content-Length": "99999999"]
      ) {
        client?.urlProtocol(self, didReceive: http, cacheStoragePolicy: .notAllowed)
        client?.urlProtocolDidFinishLoading(self)
      }
    case .redirectWithoutLocation:
      if let http = HTTPURLResponse(
        url: url, statusCode: 307, httpVersion: "HTTP/1.1", headerFields: [:]
      ) {
        client?.urlProtocol(self, didReceive: http, cacheStoragePolicy: .notAllowed)
        client?.urlProtocolDidFinishLoading(self)
      }
    case .networkTimeout:
      client?.urlProtocol(self, didFailWithError: URLError(.timedOut))
    case .hangUntilStopped:
      break
    }
  }

  /// 响应 URLSession 任务取消。
  override func stopLoading() {}
}

/// 模拟可编程异常抛出的 iCloud 文件控制器替身。
private final class FaultyUbiquitousController: UbiquitousFileControlling, @unchecked Sendable {
  var statusError: (any Error)?
  var evictError: (any Error)?
  var trashError: (any Error)?
  var statusValue = UbiquitousItemStatus(
    isUbiquitousItem: true,
    isUploaded: true,
    isUploading: false,
    isDownloading: false,
    hasUnresolvedConflicts: false,
    uploadingErrorDescription: nil,
    downloadState: .current
  )

  /// 返回预设状态或抛出注入探测异常。
  func ubiquitousStatus(at url: URL) throws -> UbiquitousItemStatus {
    if let statusError { throw statusError }
    return statusValue
  }

  /// 按预设决定驱逐成功或抛出异常。
  func evictUbiquitousItem(at url: URL) throws {
    if let evictError { throw evictError }
  }

  /// 按预设决定移入废纸篓成功或抛出异常。
  func trashItem(at url: URL) throws -> URL {
    if let trashError { throw trashError }
    try FileManager.default.removeItem(at: url)
    return URL(fileURLWithPath: "/Users/demo/.Trash/\(url.lastPathComponent)")
  }
}

/// 仅对指定路径拒绝 `validateRemovablePath` 的轻量引擎替身。
private final class PathRejectingCloudEngine: OhMyMacEngineProtocol, Sendable {
  let blockedPath: String

  /// 使用需拦截的路径初始化测试引擎。
  init(blockedPath: String) {
    self.blockedPath = blockedPath
  }

  /// 返回占位健康状态。
  func health() -> CoreHealthInfo {
    CoreHealthInfo(
      engineVersion: "0.1.0",
      rustTarget: "aarch64",
      hostArch: "arm64",
      registeredProviders: [],
      uptimeMs: 0
    )
  }

  /// 返回空缓存软件清单。
  func cachedSoftware() -> [SoftwareItem] { [] }

  /// 返回空扫描软件清单。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] { [] }

  /// 对目标受保护路径抛出 protectedPath 错误，其余路径放行。
  func validateRemovablePath(_ path: String) throws -> Bool {
    if path == blockedPath {
      throw OhMyMacEngineError.protectedPath(path)
    }
    return true
  }

  /// 返回空应用空间分析结果。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    AppStorageBreakdown(
      appID: appID,
      binaryBytes: 0,
      cacheBytes: 0,
      userDataBytes: 0,
      otherBytes: 0,
      artifacts: []
    )
  }

  /// 返回空全局空间报告。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    GlobalSpaceReport(
      totalCacheBytes: 0,
      totalOrphanBytes: 0,
      totalQuickCleanBytes: 0,
      appCacheSummaries: [],
      orphanGroups: [],
      quickCleanItems: []
    )
  }

  /// 返回空过期列表。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] { [] }

  /// 返回默认升级成功。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }

  /// 返回默认未取消状态。
  func cancelOperation(operationID: String) -> Bool { false }
}

/// 通过本地 TCP 套接字向回环端口发送原始字节并读取全部响应字符串。
private func sendRawCloudLoopback(port: UInt16, payload: Data) throws -> String {
  let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
  guard fd >= 0 else { throw RemoteCloudError.loopbackListenerFailed("socket failed") }
  defer { Darwin.close(fd) }
  var addr = sockaddr_in()
  addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
  addr.sin_family = sa_family_t(AF_INET)
  addr.sin_port = port.bigEndian
  addr.sin_addr = in_addr(s_addr: INADDR_LOOPBACK.bigEndian)
  let connected = withUnsafePointer(to: &addr) { ptr in
    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
      Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
    }
  }
  guard connected == 0 else { throw RemoteCloudError.loopbackListenerFailed("connect failed") }
  payload.withUnsafeBytes { rawBuf in
    guard let base = rawBuf.baseAddress else { return }
    var sent = 0
    while sent < payload.count {
      let n = Darwin.send(fd, base.advanced(by: sent), payload.count - sent, 0)
      if n <= 0 { break }
      sent += n
    }
  }
  var reply = Data()
  var buf = [UInt8](repeating: 0, count: 1_024)
  while true {
    let n = Darwin.recv(fd, &buf, buf.count, 0)
    if n <= 0 { break }
    reply.append(contentsOf: buf[0..<n])
  }
  return String(decoding: reply, as: UTF8.self)
}

/// 覆盖云盘传输层、回环监听器与 iCloud 驱逐边界的测试套件。
@Suite("CoreCov: Cloud Transport, Loopback & iCloud Eviction", .serialized)
struct CoreCovCloudTransportAndEvictionTests {
  /// 验证 RedirectBlockingCloudHTTPTransport 处理非 HTTP 响应、超长 Content-Length、无 Location 3xx、超时与取消。
  @Test(
    "RedirectBlockingCloudHTTPTransport handles non-HTTP, Content-Length cap, timeout, and cancel")
  func cloudHTTPTransportEdgeErrors() async throws {
    let transport = RedirectBlockingCloudHTTPTransport(
      timeoutInterval: 5,
      maxResponseBytes: 1_024,
      protocolClasses: [CloudEdgeURLProtocol.self]
    )
    let req = URLRequest(
      url: try #require(URL(string: "https://www.googleapis.com/drive/v3/about")))

    CloudEdgeURLProtocol.setMode(.nonHTTP)
    await #expect(throws: RemoteCloudError.self) { _ = try await transport.send(req) }

    CloudEdgeURLProtocol.setMode(.oversizedContentLength)
    await #expect(throws: RemoteCloudError.responseTooLarge(1_024)) {
      _ = try await transport.send(req)
    }

    CloudEdgeURLProtocol.setMode(.redirectWithoutLocation)
    await #expect(throws: RemoteCloudError.redirectBlocked("HTTP 307 -> unknown")) {
      _ = try await transport.send(req)
    }

    CloudEdgeURLProtocol.setMode(.networkTimeout)
    await #expect(throws: RemoteCloudError.self) { _ = try await transport.send(req) }

    CloudEdgeURLProtocol.setMode(.hangUntilStopped)
    let cancelTask = Task { try await transport.send(req) }
    try await Task.sleep(for: .milliseconds(60))
    cancelTask.cancel()
    await #expect(throws: CancellationError.self) { _ = try await cancelTask.value }
  }

  /// 验证 POSIXLoopbackOAuthListener 拒绝非 GET 与畸形请求，并正确响应任务取消与等待超时。
  @Test("POSIXLoopbackOAuthListener rejects POST/bad UTF-8, supports cancel and timeout")
  func cloudLoopbackListenerEdgeCases() async throws {
    let listener = POSIXLoopbackOAuthListener()
    let session = try listener.startSession(timeoutSeconds: 5)
    defer { session.close() }
    let port = UInt16(try #require(URLComponents(string: session.redirectURI)?.port))

    let waitTask = Task { try await session.waitForCallbackURL() }
    let postReply = try sendRawCloudLoopback(
      port: port,
      payload: Data("POST /oauth/callback HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".utf8)
    )
    #expect(postReply.contains("405 Method Not Allowed"))

    let badUTF8Reply = try sendRawCloudLoopback(
      port: port,
      payload: Data([0xFF, 0xFE, 0x0D, 0x0A, 0x0D, 0x0A])
    )
    #expect(badUTF8Reply.contains("400 Bad Request"))

    waitTask.cancel()
    await #expect(throws: RemoteCloudError.authorizationCancelled) {
      _ = try await waitTask.value
    }

    let timeoutSession = try listener.startSession(timeoutSeconds: 1)
    defer { timeoutSession.close() }
    await #expect(throws: RemoteCloudError.self) {
      _ = try await timeoutSession.waitForCallbackURL()
    }
  }

  /// 验证 ICloudEvictionService 的 FoundationUbiquitousFileController、probeEvictionSafety、异常与部分失败路径。
  @Test(
    "ICloudEvictionService covers Foundation controller, probeEvictionSafety, and error branches")
  func iCloudEvictionServiceControllerAndErrorBranches() async throws {
    let rawRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-cov-icloud-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: rawRoot, withIntermediateDirectories: true)
    let root = rawRoot.resolvingSymlinksInPath()
    defer { try? FileManager.default.removeItem(at: root) }

    let probeFile = root.appendingPathComponent("plain.txt")
    try Data("hello".utf8).write(to: probeFile)
    let foundationCtrl = FoundationUbiquitousFileController()
    let plainStatus = try foundationCtrl.ubiquitousStatus(at: probeFile)
    #expect(plainStatus.isUbiquitousItem != true)
    let missingURL = root.appendingPathComponent("does-not-exist.bin")
    let missingStatus = try? foundationCtrl.ubiquitousStatus(at: missingURL)
    #expect(missingStatus == nil || missingStatus?.isUbiquitousItem != true)
    try? foundationCtrl.evictUbiquitousItem(at: probeFile)
    #expect(FileManager.default.fileExists(atPath: probeFile.path))
    #expect(throws: (any Error).self) { _ = try foundationCtrl.trashItem(at: missingURL) }

    let iCloudRoot = root.appendingPathComponent("Library/Mobile Documents", isDirectory: true)
    let cloudDocs = iCloudRoot.appendingPathComponent("com~apple~CloudDocs", isDirectory: true)
    let cloudStorage = root.appendingPathComponent("Library/CloudStorage", isDirectory: true)
    let gdriveDir = cloudStorage.appendingPathComponent("GoogleDrive-u", isDirectory: true)
    try FileManager.default.createDirectory(at: cloudDocs, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: gdriveDir, withIntermediateDirectories: true)

    let f1 = cloudDocs.appendingPathComponent("a.bin")
    let f2 = cloudDocs.appendingPathComponent("b.bin")
    let protectedFile = cloudDocs.appendingPathComponent("protected.bin")
    try Data(repeating: 1, count: 8_192).write(to: f1)
    try Data(repeating: 2, count: 8_192).write(to: f2)
    try Data(repeating: 3, count: 8_192).write(to: protectedFile)

    let faultyCtrl = FaultyUbiquitousController()
    let rejectEngine = PathRejectingCloudEngine(blockedPath: protectedFile.path)
    let service = ICloudEvictionService(
      engine: rejectEngine,
      controller: faultyCtrl,
      iCloudRootURL: iCloudRoot,
      cloudStorageRootURL: cloudStorage
    )

    faultyCtrl.statusError = NSError(domain: NSPOSIXErrorDomain, code: Int(EACCES))
    let probes = await service.probeEvictionSafety(paths: [
      f1.path,
      protectedFile.path,
      iCloudRoot.path,
      "relative/path",
      "/a/../b",
    ])
    #expect(probes.count == 5)
    #expect(probes[1].blockReason == .protectedPath)
    #expect(probes[2].blockReason == .protectedPath)
    #expect(probes[3].blockReason == .invalidPath)
    #expect(probes[4].blockReason == .invalidPath)

    faultyCtrl.statusError = nil
    faultyCtrl.evictError = NSError(domain: NSCocoaErrorDomain, code: NSFileNoSuchFileError)
    let goneReport = try await service.evictLocalCopies(paths: [f1.path])
    #expect(goneReport.alreadyGoneCount == 1)

    faultyCtrl.evictError = NSError(domain: NSPOSIXErrorDomain, code: Int(EPERM))
    let failEvict = try await service.evictLocalCopies(paths: [f1.path])
    #expect(failEvict.failedCount == 1)

    faultyCtrl.evictError = nil
    let partialEvict = try await service.evictLocalCopies(paths: [f1.path, protectedFile.path])
    #expect(partialEvict.evictedCount == 1 && partialEvict.blockedCount == 1)

    await #expect(throws: OhMyMacEngineError.self) {
      _ = try await service.trashCloudItems(paths: [], confirmedCloudDelete: true)
    }

    let symlinkInCloudStorage = gdriveDir.appendingPathComponent("link.bin")
    try FileManager.default.createSymbolicLink(
      atPath: symlinkInCloudStorage.path, withDestinationPath: probeFile.path
    )
    let missingInCloud = gdriveDir.appendingPathComponent("missing.bin")
    faultyCtrl.trashError = NSError(domain: NSPOSIXErrorDomain, code: Int(EPERM))
    let trashFail = try await service.trashCloudItems(
      paths: [
        "bad/relative",
        protectedFile.path,
        symlinkInCloudStorage.path,
        missingInCloud.path,
        f2.path,
      ],
      confirmedCloudDelete: true
    )
    #expect(trashFail.alreadyGoneCount == 1)
    #expect(trashFail.failedCount == 4)

    faultyCtrl.trashError = NSError(domain: NSCocoaErrorDomain, code: NSFileNoSuchFileError)
    let trashGone = try await service.trashCloudItems(paths: [f2.path], confirmedCloudDelete: true)
    #expect(trashGone.alreadyGoneCount == 1)
  }
}
