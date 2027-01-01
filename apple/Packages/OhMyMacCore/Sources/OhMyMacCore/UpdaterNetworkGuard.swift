// 为自更新客户端、Sparkle 更新器与更新目录拉取提供统一的 SSRF、HTTPS 重定向防降级与流式字节上限守卫。

import Foundation

/// 提供更新链路专用的主机合法性校验、私有/环回 IP 拦截与受限响应读取能力。
public enum UpdaterNetworkGuard {
  public static let defaultMetadataMaxBytes = 4 * 1024 * 1024  // 元数据响应上限（4 MiB）
  public static let defaultCatalogMaxBytes = 32 * 1024 * 1024  // Cask 目录响应上限（32 MiB）
  public static let defaultSelfUpdateDMGMaxBytes: Int64 = 512 * 1024 * 1024  // 自更新 DMG 上限（512 MiB）
  public static let githubAllowedDomainSuffixes = [  // 官方 GitHub Release 与附件分发白名单域名后缀
    "github.com",
    "githubusercontent.com",
    "githubassets.com",
  ]

  /// 校验目标 URL 满足协议安全、无内嵌凭据、非内网/环回地址以及可选域名白名单约束。
  static func validateURL(
    _ url: URL,
    allowHTTP: Bool = false,
    allowedDomainSuffixes: [String] = []
  ) throws {
    let scheme = url.scheme?.lowercased() ?? ""
    guard scheme == "https" || (allowHTTP && scheme == "http") else {
      throw AppUpdateError.networkFailure("Blocked insecure URL scheme: \(scheme)")
    }
    guard url.user == nil, url.password == nil else {
      throw AppUpdateError.networkFailure("Blocked URL containing embedded credentials")
    }
    guard let rawHost = url.host, !rawHost.isEmpty else {
      throw AppUpdateError.networkFailure("Missing URL host")
    }
    let host = PublicEndpointNetworkGuard.normalizeHost(rawHost)
    guard isPublicHost(host) else {
      throw AppUpdateError.networkFailure("Blocked non-public or loopback host: \(host)")
    }
    if !allowedDomainSuffixes.isEmpty {
      let allowed = allowedDomainSuffixes.contains { suffix in
        host == suffix || host.hasSuffix(".\(suffix)")
      }
      guard allowed else {
        throw AppUpdateError.networkFailure("Blocked redirect to untrusted host: \(host)")
      }
    }
  }

  /// 通过异步 DNS 预解析确认远端主机解析地址合法（兼容系统代理与 RFC 2544 透明代理 Fake-IP）。
  static func verifyResolvedIPsArePublic(
    for url: URL,
    resolver: (any MailDNSResolving)? = nil,
    usesSystemProxy: (@Sendable (URL) -> Bool)? = nil
  ) async throws {
    let effectiveResolver = resolver ?? POSIXMailDNSResolver(timeoutSeconds: 6)
    let effectiveProxyCheck =
      usesSystemProxy
      ?? (resolver == nil ? PublicEndpointNetworkGuard.hasConfiguredSystemProxy : nil)
    do {
      try await PublicEndpointNetworkGuard.verifyResolvedIPsArePublic(
        for: url,
        resolver: effectiveResolver,
        usesSystemProxy: effectiveProxyCheck
      )
    } catch let violation as PublicEndpointViolation {
      throw AppUpdateError.networkFailure(violation.localizedDescription)
    } catch {
      throw AppUpdateError.networkFailure(error.localizedDescription)
    }
  }

  /// 判断标准化主机名或 IP 字面量是否排除环回、链路本地、内网地址、过渡前缀与混淆数字主机。
  static func isPublicHost(_ rawHost: String) -> Bool {
    PublicEndpointNetworkGuard.isPublicHost(rawHost)
  }

  /// 通过原生分块数据回调流式读取 HTTP 响应体并在超过指定字节上限时立即中止连接。
  static func fetchBoundedData(
    session: URLSession,
    request: URLRequest,
    maxBytes: Int
  ) async throws -> (Data, HTTPURLResponse) {
    let bufferLock = NSLock()
    let dataBox = LockedDataBox()
    let http = try await streamBounded(
      session: session,
      request: request,
      maxBytes: Int64(maxBytes),
      redirectDelegate: nil,
      onChunk: { chunk, _, expectedLength in
        bufferLock.withLock {
          if dataBox.data.isEmpty, expectedLength > 0 {
            dataBox.data.reserveCapacity(min(Int(expectedLength), maxBytes))
          }
          dataBox.data.append(chunk)
        }
      }
    )
    let collected = bufferLock.withLock { dataBox.data }
    return (collected, http)
  }

  /// 使用原生 `URLSessionDataDelegate` 以大块网络缓冲区流式接收响应并强制执行体积上限与重定向守卫。
  static func streamBounded(
    session: URLSession,
    request: URLRequest,
    maxBytes: Int64,
    redirectDelegate: UpdaterRedirectSecurityDelegate?,
    onChunk: @escaping @Sendable (Data, Int64, Int64) throws -> Void
  ) async throws -> HTTPURLResponse {
    let task = session.dataTask(with: request)
    let delegate = BoundedChunkStreamDelegate(
      maxBytes: maxBytes,
      redirectDelegate: redirectDelegate,
      onChunk: onChunk
    )
    task.delegate = delegate
    return try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { continuation in
        delegate.start(task: task, continuation: continuation)
      }
    } onCancel: {
      task.cancel()
    }
  }

  /// 校验单个 IPv4 或 IPv6 地址字符串属于可路由公网单播空间。
  static func isPublicIPAddress(_ rawIP: String) -> Bool {
    PublicEndpointNetworkGuard.isPublicIPAddress(rawIP)
  }
}

/// 在并发回调闭包间安全承载可变字节缓冲区的最小引用包装器。
private final class LockedDataBox: @unchecked Sendable {
  var data = Data()
}

/// 基于 `URLSessionDataDelegate` 的分块受限流式接收代理，彻底替代逐字节异步迭代。
private final class BoundedChunkStreamDelegate: NSObject, URLSessionDataDelegate,
  @unchecked Sendable
{
  private let lock = NSLock()
  private let maxBytes: Int64
  private let redirectDelegate: UpdaterRedirectSecurityDelegate?
  private let onChunk: @Sendable (Data, Int64, Int64) throws -> Void
  private var httpResponse: HTTPURLResponse?
  private var expectedLength: Int64 = 0
  private var receivedBytes: Int64 = 0
  private var recordedError: Error?
  private var continuation: CheckedContinuation<HTTPURLResponse, Error>?
  private var isFinished = false

  /// 初始化带字节上限、重定向守卫与分块回调的数据流代理。
  init(
    maxBytes: Int64,
    redirectDelegate: UpdaterRedirectSecurityDelegate?,
    onChunk: @escaping @Sendable (Data, Int64, Int64) throws -> Void
  ) {
    self.maxBytes = maxBytes
    self.redirectDelegate = redirectDelegate
    self.onChunk = onChunk
    super.init()
  }

  /// 绑定续体并启动底层网络数据任务。
  func start(
    task: URLSessionDataTask,
    continuation: CheckedContinuation<HTTPURLResponse, Error>
  ) {
    lock.withLock { self.continuation = continuation }
    task.resume()
  }

  /// 在重定向前委托统一安全策略代理校验目标协议与主机合法性。
  func urlSession(
    _ session: URLSession,
    task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest,
    completionHandler: @escaping (URLRequest?) -> Void
  ) {
    if let redirectDelegate {
      redirectDelegate.urlSession(
        session,
        task: task,
        willPerformHTTPRedirection: response,
        newRequest: request,
        completionHandler: completionHandler
      )
    } else {
      completionHandler(request)
    }
  }

  /// 收到响应头时校验 HTTP 类型及声明体积上限，越界立即取消连接。
  func urlSession(
    _ session: URLSession,
    dataTask: URLSessionDataTask,
    didReceive response: URLResponse,
    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
  ) {
    guard let http = response as? HTTPURLResponse else {
      recordErrorIfNeeded(AppUpdateError.networkFailure(L10n.tr("updater.error.nonHttpResponse")))
      completionHandler(.cancel)
      return
    }
    if http.expectedContentLength > maxBytes {
      recordErrorIfNeeded(
        AppUpdateError.networkFailure("Response exceeds maximum allowed size (\(maxBytes) bytes)")
      )
      completionHandler(.cancel)
      return
    }
    lock.withLock {
      httpResponse = http
      expectedLength = max(http.expectedContentLength, 0)
    }
    completionHandler(.allow)
  }

  /// 按操作系统投递的大块缓冲区校验累计字节数并交由调用方处理。
  func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
    let state = lock.withLock { () -> (Bool, Int64, Int64) in
      if recordedError != nil {
        return (false, receivedBytes, expectedLength)
      }
      let nextTotal = receivedBytes + Int64(data.count)
      if nextTotal > maxBytes {
        recordedError = AppUpdateError.networkFailure(
          "Response exceeded maximum allowed size (\(maxBytes) bytes)"
        )
        return (false, nextTotal, expectedLength)
      }
      receivedBytes = nextTotal
      return (true, nextTotal, expectedLength)
    }
    guard state.0 else {
      dataTask.cancel()
      return
    }
    do {
      try onChunk(data, state.1, state.2)
    } catch {
      recordErrorIfNeeded(error)
      dataTask.cancel()
    }
  }

  /// 任务完成或失败时仅恢复一次续体返回结果或标准化错误。
  func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
    let outcome = lock.withLock {
      () -> (CheckedContinuation<HTTPURLResponse, Error>?, HTTPURLResponse?, Error?) in
      guard !isFinished else { return (nil, nil, nil) }
      isFinished = true
      let cont = continuation
      continuation = nil
      return (cont, httpResponse, recordedError)
    }
    guard let cont = outcome.0 else { return }
    if let recorded = outcome.2 {
      cont.resume(throwing: recorded)
    } else if let error {
      if (error as? URLError)?.code == .cancelled {
        cont.resume(throwing: CancellationError())
      } else {
        cont.resume(throwing: error)
      }
    } else if let http = outcome.1 {
      cont.resume(returning: http)
    } else {
      cont.resume(
        throwing: AppUpdateError.networkFailure(L10n.tr("updater.error.nonHttpResponse"))
      )
    }
  }

  /// 在尚未记录错误时保存首个触发中止的错误原因。
  private func recordErrorIfNeeded(_ error: Error) {
    lock.withLock {
      if recordedError == nil {
        recordedError = error
      }
    }
  }
}

/// 拦截更新请求中的 HTTPS→HTTP 降级与内网/越界重定向的会话代理。
final class UpdaterRedirectSecurityDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
  private let allowHTTP: Bool
  private let allowedDomainSuffixes: [String]

  /// 使用协议降级开关与可选域名后缀白名单初始化重定向安全代理。
  init(allowHTTP: Bool = false, allowedDomainSuffixes: [String] = []) {
    self.allowHTTP = allowHTTP
    self.allowedDomainSuffixes = allowedDomainSuffixes
    super.init()
  }

  /// 在每次 HTTP 重定向前校验目标协议不得由 HTTPS 降级且目标主机合法可信。
  func urlSession(
    _ session: URLSession,
    task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest,
    completionHandler: @escaping (URLRequest?) -> Void
  ) {
    guard let nextURL = request.url else {
      completionHandler(nil)
      return
    }
    let prevScheme = response.url?.scheme?.lowercased() ?? ""
    let nextScheme = nextURL.scheme?.lowercased() ?? ""
    if prevScheme == "https" && nextScheme != "https" {
      completionHandler(nil)
      return
    }
    do {
      try UpdaterNetworkGuard.validateURL(
        nextURL,
        allowHTTP: allowHTTP && prevScheme != "https",
        allowedDomainSuffixes: allowedDomainSuffixes
      )
      completionHandler(request)
    } catch {
      completionHandler(nil)
    }
  }
}
