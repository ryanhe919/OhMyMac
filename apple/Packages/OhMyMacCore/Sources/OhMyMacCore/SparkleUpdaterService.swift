// 协调 Sparkle 应用直连更新流程、并发任务追踪与安全子进程执行。

import Foundation
import Synchronization

/// 封装执行一次 Sparkle 直连应用更新所需的目标与安装包元数据。
public struct SparkleUpdateRequest: Sendable {
  public let operationID: String
  public let item: SoftwareItem
  public let latestVersion: String
  public let downloadURL: URL
  public let edSignature: String?
  public let expectedLength: UInt64?
  public let minimumSystemVersion: String?

  /// 创建包含目标应用、下载地址与校验元数据的直连更新请求。
  public init(
    operationID: String,
    item: SoftwareItem,
    latestVersion: String,
    downloadURL: URL,
    edSignature: String? = nil,
    expectedLength: UInt64? = nil,
    minimumSystemVersion: String? = nil
  ) {
    self.operationID = operationID
    self.item = item
    self.latestVersion = latestVersion
    self.downloadURL = downloadURL
    self.edSignature = edSignature
    self.expectedLength = expectedLength
    self.minimumSystemVersion = minimumSystemVersion
  }
}

/// 负责执行 Sparkle 安装包下载、签名核验、解包与原子替换的服务。
public final class SparkleUpdaterService: Sendable {
  static let maxDownloadBytes: Int64 = 4 * 1024 * 1024 * 1024  // 单次直连更新允许的最大安装包字节数

  /// 封装向调用方汇报阶段日志与失败状态的轻量日志器。
  struct OperationLogger: Sendable {
    let operationID: String
    let onLog: @Sendable (OperationLogEvent) -> Void

    /// 发送一条带可选进度和结束状态的操作日志事件。
    func emit(
      _ stream: String,
      _ line: String,
      progress: Double? = nil,
      finished: Bool = false,
      succeeded: Bool? = nil
    ) {
      onLog(
        OperationLogEvent(
          operationID: operationID,
          stream: stream,
          line: line,
          progress: progress,
          isFinished: finished,
          succeeded: succeeded
        )
      )
    }

    /// 输出失败日志与终态事件并返回失败标记。
    func fail(_ reason: String) -> Bool {
      emit("stderr", "Error: \(reason)")
      emit("status", "Sparkle 更新失败：\(reason)", progress: 0.0, finished: true, succeeded: false)
      return false
    }

    /// 输出任务被用户取消的终态事件并返回失败标记。
    func emitCancelled() -> Bool {
      emit("status", "任务已由用户取消", progress: 0.0, finished: true, succeeded: false)
      return false
    }
  }

  /// 表示直连更新内部校验阶段产生的文本错误。
  struct UpdateFailure: Error, Sendable {
    let message: String
  }

  /// 封装前置安全检查通过后供后续阶段复用的校验上下文。
  struct PreflightContext: Sendable {
    let targetURL: URL
    let publicEDKey: String?
    let edSignature: String?
    let allowHTTPRedirect: Bool
  }

  /// 记录外部命令行子进程的退出码与标准输出流文本。
  struct ProcessResult: Sendable {
    let exitCode: Int32
    let stdout: String
    let stderr: String
  }

  let sessionConfiguration: URLSessionConfiguration
  let activeDownloadTasks = Mutex<[String: URLSessionDownloadTask]>([:])
  let activeProcesses = Mutex<[String: Process]>([:])
  let cancelledOperations = Mutex<Set<String>>([])

  /// 创建使用自定义或默认临时网络配置的直连更新服务。
  public init(sessionConfiguration: URLSessionConfiguration? = nil) {
    if let sessionConfiguration {
      self.sessionConfiguration =
        (sessionConfiguration.copy() as? URLSessionConfiguration) ?? sessionConfiguration
    } else {
      let cfg = URLSessionConfiguration.ephemeral
      cfg.timeoutIntervalForRequest = 30
      cfg.timeoutIntervalForResource = 1800
      cfg.waitsForConnectivity = false
      self.sessionConfiguration = cfg
    }
  }

  /// 取消指定操作标识对应的活跃下载任务与子进程。
  public func cancel(operationID: String) {
    cancelledOperations.withLock { _ = $0.insert(operationID) }
    let task = activeDownloadTasks.withLock { $0.removeValue(forKey: operationID) }
    task?.cancel()
    let proc = activeProcesses.withLock { $0.removeValue(forKey: operationID) }
    if let proc, proc.isRunning {
      proc.terminate()
    }
  }

  /// 查询指定操作标识是否已被标记为取消状态。
  func isCancelled(_ operationID: String) -> Bool {
    cancelledOperations.withLock { $0.contains(operationID) }
  }

  /// 清理已完成或已中止操作的任务与取消状态追踪记录。
  func clearOperationTracking(_ operationID: String) {
    activeDownloadTasks.withLock { _ = $0.removeValue(forKey: operationID) }
    activeProcesses.withLock { _ = $0.removeValue(forKey: operationID) }
    cancelledOperations.withLock { _ = $0.remove(operationID) }
  }

  /// 执行已安装应用的完整 Sparkle 直连更新流程。
  public func updateApp(
    _ request: SparkleUpdateRequest,
    engine: any OhMyMacEngineProtocol,
    onLog: @escaping @Sendable (OperationLogEvent) -> Void,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)? = nil
  ) async -> Bool {
    defer { clearOperationTracking(request.operationID) }

    let logger = OperationLogger(operationID: request.operationID, onLog: onLog)
    logger.emit(
      "status",
      "$ sparkle-update \(request.item.name) \(request.item.version ?? "?") → \(request.latestVersion)",
      progress: 0.04
    )

    let preflight: PreflightContext
    switch validatePreflight(request: request, engine: engine) {
    case .success(let context):
      preflight = context
    case .failure(let error):
      return logger.fail(error.message)
    }

    let stagingDir: URL
    do {
      stagingDir = try makePrivateStagingDirectory()
    } catch {
      return logger.fail("无法创建临时暂存目录：\(error.localizedDescription)")
    }
    defer { try? FileManager.default.removeItem(at: stagingDir) }

    guard
      let archiveURL = await downloadArchiveStep(
        request: request,
        stagingDir: stagingDir,
        allowHTTPRedirect: preflight.allowHTTPRedirect,
        logger: logger
      )
    else {
      return false
    }

    let edSignatureVerified: Bool
    switch verifyDownloadedArchiveSignature(
      archiveURL: archiveURL,
      preflight: preflight,
      logger: logger
    ) {
    case .success(let verified):
      edSignatureVerified = verified
    case .failure(let error):
      return logger.fail(error.message)
    }

    guard
      let payload = await extractArchiveStep(
        archiveURL: archiveURL,
        stagingDir: stagingDir,
        request: request,
        targetURL: preflight.targetURL,
        skipDMGVerify: edSignatureVerified,
        logger: logger
      )
    else {
      return false
    }

    let oldCodesign = Self.inspectCodeSignature(at: preflight.targetURL)
    let installContext = PayloadInstallContext(
      request: request,
      oldCodesign: oldCodesign,
      edSignatureVerified: edSignatureVerified,
      targetURL: preflight.targetURL,
      logger: logger
    )
    return await installExtractedPayload(
      payload,
      context: installContext,
      engine: engine,
      onLog: onLog,
      onSudoPrompt: onSudoPrompt
    )
  }

  /// 执行受操作取消追踪保护的外部子进程调用。
  func runTrackedProcess(
    operationID: String,
    executable: String,
    arguments: [String]
  ) -> ProcessResult {
    Self.runProcess(
      executable,
      arguments: arguments,
      onStarted: { [weak self] proc in
        self?.activeProcesses.withLock { $0[operationID] = proc }
        if self?.isCancelled(operationID) == true, proc.isRunning {
          proc.terminate()
        }
      },
      onFinished: { [weak self] in
        self?.activeProcesses.withLock { _ = $0.removeValue(forKey: operationID) }
      }
    )
  }

  /// 同步运行外部命令并并发排空标准输出与错误输出管道。
  static func runProcess(
    _ executable: String,
    arguments: [String],
    onStarted: ((Process) -> Void)? = nil,
    onFinished: (() -> Void)? = nil
  ) -> ProcessResult {
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: executable)
    proc.arguments = arguments
    proc.standardInput = FileHandle.nullDevice
    let outPipe = Pipe()
    let errPipe = Pipe()
    proc.standardOutput = outPipe
    proc.standardError = errPipe

    do {
      try proc.run()
    } catch {
      return ProcessResult(exitCode: -1, stdout: "", stderr: error.localizedDescription)
    }
    onStarted?(proc)
    defer { onFinished?() }

    let group = DispatchGroup()
    let outBox = Mutex<Data>(Data())
    let errBox = Mutex<Data>(Data())

    group.enter()
    DispatchQueue.global(qos: .utility).async {
      let data = outPipe.fileHandleForReading.readDataToEndOfFile()
      outBox.withLock { $0 = data }
      group.leave()
    }

    group.enter()
    DispatchQueue.global(qos: .utility).async {
      let data = errPipe.fileHandleForReading.readDataToEndOfFile()
      errBox.withLock { $0 = data }
      group.leave()
    }

    proc.waitUntilExit()
    group.wait()

    let outData = outBox.withLock { $0 }
    let errData = errBox.withLock { $0 }
    return ProcessResult(
      exitCode: proc.terminationStatus,
      stdout: String(data: outData, encoding: .utf8) ?? "",
      stderr: String(data: errData, encoding: .utf8) ?? ""
    )
  }

  /// 校验目标应用资格、路径安全护栏、最低系统版本与传输签名策略。
  private func validatePreflight(
    request: SparkleUpdateRequest,
    engine: any OhMyMacEngineProtocol
  ) -> Result<PreflightContext, UpdateFailure> {
    let item = request.item
    guard !item.isProtected else {
      return .failure(UpdateFailure(message: "受系统保护的应用不允许替换"))
    }
    guard item.installPath.hasSuffix(".app") else {
      return .failure(UpdateFailure(message: "目标路径不是有效的 .app 应用包：\(item.installPath)"))
    }
    do {
      _ = try engine.validateRemovablePath(item.installPath)
    } catch {
      return .failure(UpdateFailure(message: "安全护栏拒绝修改目标路径：\(error.localizedDescription)"))
    }

    let targetURL = URL(fileURLWithPath: item.installPath)
    guard FileManager.default.fileExists(atPath: targetURL.path) else {
      return .failure(UpdateFailure(message: "目标应用不存在：\(targetURL.path)"))
    }
    if let vals = try? targetURL.resourceValues(forKeys: [.isSymbolicLinkKey]),
      vals.isSymbolicLink == true
    {
      return .failure(UpdateFailure(message: "目标路径是符号链接，拒绝覆盖替换：\(targetURL.path)"))
    }
    if request.downloadURL.pathExtension.lowercased() == "delta" {
      return .failure(UpdateFailure(message: "不支持 Sparkle 增量差分包（.delta），请在应用内更新"))
    }
    if let osError = checkMinimumSystemVersion(request.minimumSystemVersion) {
      return .failure(UpdateFailure(message: osError))
    }

    return validateSignatureAndScheme(request: request, targetURL: targetURL)
  }

  /// 校验当前宿主机系统版本是否满足更新包声明的最低版本要求。
  private func checkMinimumSystemVersion(_ minimumSystemVersion: String?) -> String? {
    guard let minOS = minimumSystemVersion, !minOS.isEmpty else { return nil }
    let version = ProcessInfo.processInfo.operatingSystemVersion
    let hostOS = "\(version.majorVersion).\(version.minorVersion).\(version.patchVersion)"
    if VersionComparator.compare(hostOS, minOS) == .orderedAscending {
      return "该新版本要求 macOS \(minOS)+，当前系统版本为 \(hostOS)"
    }
    return nil
  }

  /// 校验公钥声明、数字签名完整性以及下载地址传输协议安全性。
  private func validateSignatureAndScheme(
    request: SparkleUpdateRequest,
    targetURL: URL
  ) -> Result<PreflightContext, UpdateFailure> {
    let resolvedPublicKey =
      request.item.sparklePublicEDKey
      ?? Self.readInfoPlistString(at: targetURL, key: "SUPublicEDKey")
    let activePublicKey = resolvedPublicKey.flatMap { $0.isEmpty ? nil : $0 }
    let activeSignature = request.edSignature.flatMap { $0.isEmpty ? nil : $0 }
    let requireEdSignature = activePublicKey != nil

    if requireEdSignature && activeSignature == nil {
      return .failure(
        UpdateFailure(
          message: "当前应用声明了 SUPublicEDKey，但 Appcast 缺少 sparkle:edSignature，已拒绝降级校验"
        )
      )
    }

    let scheme = request.downloadURL.scheme?.lowercased() ?? ""
    let allowHTTPRedirect = requireEdSignature && activeSignature != nil
    if scheme != "https" {
      guard scheme == "http", allowHTTPRedirect else {
        return .failure(UpdateFailure(message: "非 HTTPS 下载链接缺少 Sparkle Ed25519 签名，已拒绝下载"))
      }
    }

    return .success(
      PreflightContext(
        targetURL: targetURL,
        publicEDKey: activePublicKey,
        edSignature: activeSignature,
        allowHTTPRedirect: allowHTTPRedirect
      )
    )
  }

  /// 创建仅限当前用户访问的隔离临时暂存目录。
  private func makePrivateStagingDirectory() throws -> URL {
    let stagingDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-sparkle-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(
      at: stagingDir,
      withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700]
    )
    return stagingDir
  }

  /// 执行安装包下载步骤并统一处理取消与网络异常汇报。
  private func downloadArchiveStep(
    request: SparkleUpdateRequest,
    stagingDir: URL,
    allowHTTPRedirect: Bool,
    logger: OperationLogger
  ) async -> URL? {
    logger.emit("stdout", "==> Downloading \(request.downloadURL.absoluteString)", progress: 0.08)
    let downloadRequest = ArchiveDownloadRequest(
      operationID: request.operationID,
      appName: request.item.name,
      url: request.downloadURL,
      stagingDir: stagingDir,
      expectedLength: request.expectedLength,
      allowHTTPRedirect: allowHTTPRedirect
    )

    do {
      let archiveURL = try await downloadArchive(downloadRequest, onLog: logger.onLog)
      if isCancelled(request.operationID) {
        _ = logger.emitCancelled()
        return nil
      }
      return archiveURL
    } catch is CancellationError {
      _ = logger.emitCancelled()
      return nil
    } catch {
      if isCancelled(request.operationID) {
        _ = logger.emitCancelled()
        return nil
      }
      _ = logger.fail("下载失败：\(error.localizedDescription)")
      return nil
    }
  }

  /// 在应用声明公钥时验证下载归档的 Ed25519 数字签名。
  private func verifyDownloadedArchiveSignature(
    archiveURL: URL,
    preflight: PreflightContext,
    logger: OperationLogger
  ) -> Result<Bool, UpdateFailure> {
    guard let publicEDKey = preflight.publicEDKey, let edSignature = preflight.edSignature else {
      return .success(false)
    }

    logger.emit("stdout", "==> Verifying Sparkle Ed25519 signature...", progress: 0.62)
    do {
      let valid = try Self.verifyEd25519Signature(
        fileURL: archiveURL,
        base64PublicKey: publicEDKey,
        base64Signature: edSignature
      )
      guard valid else {
        return .failure(
          UpdateFailure(message: "Sparkle Ed25519 数字签名校验失败，安装包可能已损坏或被篡改")
        )
      }
      logger.emit("stdout", "✓ Sparkle Ed25519 签名校验通过", progress: 0.65)
      return .success(true)
    } catch {
      return .failure(
        UpdateFailure(message: "Sparkle Ed25519 签名校验异常：\(error.localizedDescription)")
      )
    }
  }

  /// 准备隔离解压目录并提取安装包内的应用本体或系统安装包。
  private func extractArchiveStep(
    archiveURL: URL,
    stagingDir: URL,
    request: SparkleUpdateRequest,
    targetURL: URL,
    skipDMGVerify: Bool,
    logger: OperationLogger
  ) async -> ExtractedPayload? {
    let extractDir = stagingDir.appendingPathComponent("extracted", isDirectory: true)
    let mountRoot = stagingDir.appendingPathComponent("mnt", isDirectory: true)
    do {
      try FileManager.default.createDirectory(
        at: extractDir,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      try FileManager.default.createDirectory(
        at: mountRoot,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
    } catch {
      _ = logger.fail("无法创建解压目录：\(error.localizedDescription)")
      return nil
    }

    logger.emit("stdout", "==> Extracting \(archiveURL.lastPathComponent)...", progress: 0.68)
    let extractionRequest = ArchiveExtractionRequest(
      archiveURL: archiveURL,
      extractDir: extractDir,
      mountRoot: mountRoot,
      operationID: request.operationID,
      preferredAppFilename: targetURL.lastPathComponent,
      expectedBundleID: request.item.bundleID,
      skipDMGVerify: skipDMGVerify
    )
    do {
      let payload = try await extractArchive(extractionRequest)
      if isCancelled(request.operationID) {
        _ = logger.emitCancelled()
        return nil
      }
      return payload
    } catch {
      if isCancelled(request.operationID) {
        _ = logger.emitCancelled()
        return nil
      }
      _ = logger.fail("解压或挂载安装包失败：\(error.localizedDescription)")
      return nil
    }
  }
}
