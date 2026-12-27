// 提供 Sparkle 安装包受保护下载、实时进度回报与文件名安全净化能力。

import Foundation

extension SparkleUpdaterService {
  private static let knownArchiveExtensions: Set<String> = [  // 支持识别的常见安装包扩展名集合
    "zip", "dmg", "pkg", "mpkg", "tgz", "txz", "tbz", "tbz2", "gz", "xz", "bz2", "tar",
  ]

  /// 封装安装包下载任务所需的地址、暂存目录与安全策略参数。
  struct ArchiveDownloadRequest: Sendable {
    let operationID: String
    let appName: String
    let url: URL
    let stagingDir: URL
    let expectedLength: UInt64?
    let allowHTTPRedirect: Bool
  }

  /// 将远程安装包下载到受控暂存目录并持续上报传输进度与速度。
  func downloadArchive(
    _ request: ArchiveDownloadRequest,
    onLog: @escaping @Sendable (OperationLogEvent) -> Void
  ) async throws -> URL {
    if isCancelled(request.operationID) { throw CancellationError() }
    try UpdaterNetworkGuard.validateURL(request.url, allowHTTP: request.allowHTTPRedirect)
    let hasCustomProtocol = !(sessionConfiguration.protocolClasses ?? []).isEmpty
    if !hasCustomProtocol {
      try await UpdaterNetworkGuard.verifyResolvedIPsArePublic(for: request.url)
    }

    let fallbackFilename =
      request.url.lastPathComponent.isEmpty ? "update.zip" : request.url.lastPathComponent
    let delegate = SparkleDownloadDelegate(
      request: request,
      fallbackFilename: fallbackFilename,
      maxBytes: Self.maxDownloadBytes,
      onLog: onLog
    )
    let cfgCopy = (sessionConfiguration.copy() as? URLSessionConfiguration) ?? sessionConfiguration
    let session = URLSession(configuration: cfgCopy, delegate: delegate, delegateQueue: nil)

    return try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { continuation in
        if isCancelled(request.operationID) {
          session.invalidateAndCancel()
          continuation.resume(throwing: CancellationError())
          return
        }
        delegate.setContinuation(continuation)
        let task = session.downloadTask(with: request.url)
        activeDownloadTasks.withLock { $0[request.operationID] = task }
        task.resume()
      }
    } onCancel: { [weak self] in
      self?.cancel(operationID: request.operationID)
      session.invalidateAndCancel()
    }
  }

  /// 净化远端建议或回退的归档文件名以防御路径穿越与异常前缀。
  public static func sanitizeArchiveFilename(_ raw: String?, fallback: String) -> String {
    if let candidate = sanitizeFilenameComponent(raw),
      knownArchiveExtensions.contains(URL(fileURLWithPath: candidate).pathExtension.lowercased())
    {
      return candidate
    }
    if let fallbackName = sanitizeFilenameComponent(fallback),
      knownArchiveExtensions.contains(
        URL(fileURLWithPath: fallbackName).pathExtension.lowercased()
      )
    {
      return fallbackName
    }
    return sanitizeFilenameComponent(raw) ?? sanitizeFilenameComponent(fallback) ?? "update.zip"
  }

  /// 从原始路径文本中提取并校验安全的末级文件名片段。
  private static func sanitizeFilenameComponent(_ input: String?) -> String? {
    guard let input, !input.isEmpty else { return nil }
    let lexicalLast =
      input
      .split(whereSeparator: { $0 == "/" || $0 == "\\" })
      .last
      .map(String.init) ?? ""
    let base = lexicalLast.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !base.isEmpty,
      base != ".",
      base != "..",
      !base.hasPrefix("."),
      !base.hasPrefix("-"),
      !base.contains("/"),
      !base.contains("\\"),
      !base.contains("\0")
    else { return nil }
    return base
  }
}

/// 桥接系统下载会话回调以执行重定向防护、限额控制与实时进度推送。
private final class SparkleDownloadDelegate: NSObject, URLSessionDownloadDelegate,
  @unchecked Sendable
{
  private static let progressEmitIntervalSeconds: TimeInterval = 0.45  // 进度日志最小发送间隔秒数
  private static let minimumSpeedDisplayBytesPerSecond: Double = 512  // 展示实时速率所需的最低字节每秒阈值

  private let operationID: String
  private let appName: String
  private let stagingDir: URL
  private let fallbackFilename: String
  private let expectedLength: UInt64?
  private let maxBytes: Int64
  private let allowHTTPRedirect: Bool
  private let onLog: @Sendable (OperationLogEvent) -> Void

  private let stateLock = NSLock()
  private var continuation: CheckedContinuation<URL, Error>?
  private var lastEmitTime = Date.distantPast
  private var lastBytes: Int64 = 0
  private var lastSampleTime = Date()

  /// 使用下载请求参数与日志回调初始化会话代理实例。
  init(
    request: SparkleUpdaterService.ArchiveDownloadRequest,
    fallbackFilename: String,
    maxBytes: Int64,
    onLog: @escaping @Sendable (OperationLogEvent) -> Void
  ) {
    self.operationID = request.operationID
    self.appName = request.appName
    self.stagingDir = request.stagingDir
    self.fallbackFilename = fallbackFilename
    self.expectedLength = request.expectedLength
    self.maxBytes = maxBytes
    self.allowHTTPRedirect = request.allowHTTPRedirect
    self.onLog = onLog
  }

  /// 绑定用于接收下载完成结果的异步延续对象。
  func setContinuation(_ cont: CheckedContinuation<URL, Error>) {
    stateLock.withLock { self.continuation = cont }
  }

  /// 拦截不安全的跨协议降级与内网/环回主机重定向并在满足策略时放行后续请求。
  func urlSession(
    _ session: URLSession,
    task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest,
    completionHandler: @escaping (URLRequest?) -> Void
  ) {
    let prevScheme = response.url?.scheme?.lowercased() ?? ""
    let nextScheme = request.url?.scheme?.lowercased() ?? ""
    let downgraded = prevScheme == "https" && nextScheme != "https"
    if !downgraded, let nextURL = request.url,
      (try? UpdaterNetworkGuard.validateURL(
        nextURL,
        allowHTTP: allowHTTPRedirect && prevScheme != "https"
      )) != nil
    {
      completionHandler(request)
    } else {
      finish(
        .failure(
          NSError(
            domain: "OhMyMac.SparkleUpdater",
            code: -1022,
            userInfo: [NSLocalizedDescriptionKey: "已拦截不安全或指向内网地址的下载重定向（\(nextScheme)://）"]
          )
        )
      )
      completionHandler(nil)
      session.invalidateAndCancel()
    }
  }

  /// 校验下载体积上限并按节流间隔推送已下载字节数与实时速率。
  func urlSession(
    _ session: URLSession,
    downloadTask: URLSessionDownloadTask,
    didWriteData bytesWritten: Int64,
    totalBytesWritten: Int64,
    totalBytesExpectedToWrite: Int64
  ) {
    if totalBytesWritten > maxBytes || totalBytesExpectedToWrite > maxBytes {
      finish(
        .failure(
          NSError(
            domain: "OhMyMac.SparkleUpdater",
            code: -1023,
            userInfo: [NSLocalizedDescriptionKey: "安装包体积超过安全上限（4 GB），已中止下载"]
          )
        )
      )
      downloadTask.cancel()
      session.invalidateAndCancel()
      return
    }

    guard let sample = sampleProgressWindow(totalBytesWritten: totalBytesWritten) else { return }
    let telemetry = buildProgressTelemetry(
      totalBytesWritten: totalBytesWritten,
      totalBytesExpectedToWrite: totalBytesExpectedToWrite,
      sampleDelta: sample.delta,
      sampleDuration: sample.dt
    )

    onLog(
      OperationLogEvent(
        operationID: operationID,
        stream: "progress",
        line: telemetry.line,
        progress: telemetry.overallProgress
      )
    )
  }

  /// 校验响应状态码与目标路径安全性并将下载文件移入暂存目录。
  func urlSession(
    _ session: URLSession,
    downloadTask: URLSessionDownloadTask,
    didFinishDownloadingTo location: URL
  ) {
    if let http = downloadTask.response as? HTTPURLResponse, !(200..<300).contains(http.statusCode)
    {
      finish(
        .failure(
          NSError(
            domain: "OhMyMac.SparkleUpdater",
            code: http.statusCode,
            userInfo: [NSLocalizedDescriptionKey: "服务器返回 HTTP \(http.statusCode)"]
          )
        )
      )
      session.finishTasksAndInvalidate()
      return
    }

    let safeName = SparkleUpdaterService.sanitizeArchiveFilename(
      downloadTask.response?.suggestedFilename,
      fallback: fallbackFilename
    )
    let dest = stagingDir.appendingPathComponent(safeName)
    guard dest.standardizedFileURL.deletingLastPathComponent() == stagingDir.standardizedFileURL
    else {
      finish(
        .failure(
          NSError(
            domain: "OhMyMac.SparkleUpdater",
            code: -1024,
            userInfo: [NSLocalizedDescriptionKey: "非法下载文件名：\(safeName)"]
          )
        )
      )
      session.finishTasksAndInvalidate()
      return
    }

    do {
      try? FileManager.default.removeItem(at: dest)
      try FileManager.default.moveItem(at: location, to: dest)
      onLog(
        OperationLogEvent(
          operationID: operationID,
          stream: "stdout",
          line: "✔︎ 下载完成：\(dest.lastPathComponent)",
          progress: 0.60
        )
      )
      finish(.success(dest))
    } catch {
      finish(.failure(error))
    }
    session.finishTasksAndInvalidate()
  }

  /// 处理下载任务终结错误并确保挂起的异步延续对象必定得到恢复。
  func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
    if let error {
      let nsErr = error as NSError
      if nsErr.domain == NSURLErrorDomain && nsErr.code == NSURLErrorCancelled {
        finish(.failure(CancellationError()))
      } else {
        finish(.failure(error))
      }
      session.invalidateAndCancel()
    } else {
      finish(
        .failure(
          NSError(
            domain: "OhMyMac.SparkleUpdater",
            code: -1025,
            userInfo: [NSLocalizedDescriptionKey: "下载未返回有效安装包文件"]
          )
        )
      )
      session.finishTasksAndInvalidate()
    }
  }

  /// 线程安全地一次性恢复当前下载任务的异步延续。
  private func finish(_ result: Result<URL, Error>) {
    let cont: CheckedContinuation<URL, Error>? = stateLock.withLock {
      let current = self.continuation
      self.continuation = nil
      return current
    }
    cont?.resume(with: result)
  }

  /// 按时间节流窗口采集下载字节增量与耗时。
  private func sampleProgressWindow(totalBytesWritten: Int64) -> (dt: TimeInterval, delta: Int64)? {
    let now = Date()
    return stateLock.withLock {
      let elapsedSinceEmit = now.timeIntervalSince(lastEmitTime)
      guard elapsedSinceEmit >= Self.progressEmitIntervalSeconds else { return nil }
      let dt = max(now.timeIntervalSince(lastSampleTime), 0.1)
      let delta = max(totalBytesWritten - lastBytes, 0)
      lastEmitTime = now
      lastSampleTime = now
      lastBytes = totalBytesWritten
      return (dt, delta)
    }
  }

  /// 生成用于界面展示的下载进度文案与归一化总进度值。
  private func buildProgressTelemetry(
    totalBytesWritten: Int64,
    totalBytesExpectedToWrite: Int64,
    sampleDelta: Int64,
    sampleDuration: TimeInterval
  ) -> (line: String, overallProgress: Double) {
    let totalExpected: Int64 =
      totalBytesExpectedToWrite > 0
      ? totalBytesExpectedToWrite
      : Int64(expectedLength ?? 0)
    let clampedWritten = UInt64(max(totalBytesWritten, 0))
    let fraction: Double
    let sizeText: String
    if totalExpected > 0 {
      fraction = min(max(Double(totalBytesWritten) / Double(totalExpected), 0.0), 1.0)
      sizeText =
        "\(Self.formatBytes(clampedWritten)) / \(Self.formatBytes(UInt64(totalExpected)))"
    } else {
      let megabytes = Double(max(totalBytesWritten, 0)) / (1024.0 * 1024.0)
      fraction = 1.0 - exp(-megabytes / 80.0)
      sizeText = "已下载 \(Self.formatBytes(clampedWritten))"
    }

    let speed = Double(sampleDelta) / sampleDuration
    let speedText =
      speed >= Self.minimumSpeedDisplayBytesPerSecond ? " · \(Self.formatSpeed(speed))" : ""
    let overallProgress = 0.08 + 0.50 * fraction
    return ("正在下载 \(appName)（\(sizeText)\(speedText)）", overallProgress)
  }

  /// 将字节数格式化为人类可读的文件体积字符串。
  private static func formatBytes(_ bytes: UInt64) -> String {
    ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
  }

  /// 将每秒字节数格式化为可读的下载速率字符串。
  private static func formatSpeed(_ bps: Double) -> String {
    if bps >= 1024 * 1024 {
      return String(format: "%.1f MB/s", bps / (1024 * 1024))
    }
    return String(format: "%.0f KB/s", bps / 1024)
  }
}
