// 提供防 SSRF 的 AI 端点强校验与无缓存、无 Cookie、阻断重定向、限流 16 MiB 的安全 HTTP 传输层。

import Foundation

/// 校验大模型 API 与 OAuth 端点 URL 的传输安全与防 SSRF 约束。
public enum AIEndpointValidator {
  public static let openAIAuthHost = "auth.openai.com"  // OpenAI 官方 OAuth 授权主机
  public static let openAICodexHost = "chatgpt.com"  // OpenAI Codex Responses 官方主机
  public static let googleAIStudioHost =  // Google AI Studio 官方主机
    "generativelanguage.googleapis.com"
  public static let defaultOpenAIAPIHost = "api.openai.com"  // OpenAI API 默认官方主机
  public static let officialAIHosts: Set<String> = [  // 内置官方 AI 提供商固定 HTTPS 主机白名单
    openAIAuthHost,
    openAICodexHost,
    googleAIStudioHost,
    defaultOpenAIAPIHost,
  ]

  private static let allowedHTTPSPort = 443  // 允许的唯一显式 HTTPS 标准端口

  /// 判断规范化主机名是否属于内置官方 AI 提供商固定主机白名单。
  public static func isOfficialAIHost(_ rawHost: String) -> Bool {
    officialAIHosts.contains(PublicEndpointNetworkGuard.normalizeHost(rawHost))
  }

  /// 判断请求地址是否满足无凭据、标准 443 端口且指向内置官方 AI 提供商的纯 HTTPS 端点。
  public static func isOfficialAIHTTPSURL(_ url: URL) -> Bool {
    guard url.scheme?.lowercased() == "https",
      url.user == nil,
      url.password == nil,
      let rawHost = url.host,
      !rawHost.isEmpty,
      !rawHost.hasSuffix(".")
    else {
      return false
    }
    if let port = url.port, port != allowedHTTPSPort {
      return false
    }
    return isOfficialAIHost(rawHost)
  }

  /// 校验目标 URL 必须为合法 HTTPS、无凭据段、无片段、非内网/回环且命中可选主机白名单。
  public static func validateHTTPSURL(
    _ rawURL: String,
    allowedHosts: Set<String>? = nil
  ) throws -> URL {
    let trimmed = rawURL.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty,
      trimmed.allSatisfy(\.isASCII),
      !trimmed.contains("\\"),
      !trimmed.contains("#"),
      !trimmed.contains(where: { $0.isWhitespace || $0.isNewline })
    else {
      throw AIReviewError.invalidEndpoint("URL contains unsupported characters or fragment")
    }
    guard let components = URLComponents(string: trimmed) else {
      throw AIReviewError.invalidEndpoint("URL could not be parsed")
    }
    guard components.scheme?.lowercased() == "https" else {
      throw AIReviewError.invalidEndpoint("Only HTTPS endpoints are permitted")
    }
    guard components.user == nil, components.password == nil else {
      throw AIReviewError.invalidEndpoint("URL userinfo credentials are forbidden")
    }
    guard (components.fragment ?? "").isEmpty else {
      throw AIReviewError.invalidEndpoint("URL fragments are forbidden")
    }
    if let port = components.port, port != allowedHTTPSPort {
      throw AIReviewError.invalidEndpoint("Non-standard port \(port) is forbidden")
    }
    guard let rawHost = components.host?.lowercased(), !rawHost.isEmpty else {
      throw AIReviewError.invalidEndpoint("URL host must not be empty")
    }
    try rejectUnsafeHost(rawHost)
    if let allowedHosts {
      let normalizedAllow = Set(allowedHosts.map { $0.lowercased() })
      guard normalizedAllow.contains(rawHost) else {
        throw AIReviewError.invalidEndpoint("Host '\(rawHost)' is not in strict allowlist")
      }
    }
    guard let url = components.url else {
      throw AIReviewError.invalidEndpoint("Validated URL could not be constructed")
    }
    return url
  }

  /// 校验用户自定义的 OpenAI 兼容 Base URL（阻止 SSRF、查询参数与凭据段）。
  public static func validateCustomOpenAIBaseURL(_ rawBaseURL: String) throws -> URL {
    var trimmed = rawBaseURL.trimmingCharacters(in: .whitespacesAndNewlines)
    while trimmed.hasSuffix("/") {
      trimmed.removeLast()
    }
    let validated = try validateHTTPSURL(trimmed)
    guard let comps = URLComponents(url: validated, resolvingAgainstBaseURL: false),
      (comps.query ?? "").isEmpty
    else {
      throw AIReviewError.invalidEndpoint("Custom OpenAI base URL must not contain query string")
    }
    return validated
  }

  /// 基于已校验的 OpenAI Base URL 安全拼接 `/v1/responses` 或 `/v1/models` 等接口路径。
  public static func buildOpenAIAPIURL(baseURL: String, endpointPath: String) throws -> URL {
    let validatedBase = try validateCustomOpenAIBaseURL(baseURL)
    let normalizedPath = endpointPath.hasPrefix("/") ? endpointPath : "/\(endpointPath)"
    let baseString = validatedBase.absoluteString
    let combined: String
    if baseString.lowercased().hasSuffix("/v1"), normalizedPath.lowercased().hasPrefix("/v1/") {
      combined = baseString + String(normalizedPath.dropFirst(3))
    } else {
      combined = baseString + normalizedPath
    }
    return try validateHTTPSURL(combined)
  }

  /// 通过异步 DNS 预解析确认远端 AI 端点解析地址合法（兼容系统代理与透明代理 Fake-IP）。
  public static func verifyResolvedIPsArePublic(
    for url: URL,
    resolver: any MailDNSResolving = POSIXMailDNSResolver(timeoutSeconds: 6),
    usesSystemProxy: (@Sendable (URL) -> Bool)? = nil
  ) async throws {
    do {
      try await PublicEndpointNetworkGuard.verifyResolvedIPsArePublic(
        for: url,
        resolver: resolver,
        usesSystemProxy: usesSystemProxy
      )
    } catch let violation as PublicEndpointViolation {
      throw AIReviewError.invalidEndpoint(violation.localizedDescription)
    } catch {
      throw AIReviewError.invalidEndpoint(AITokenRedactor.redactedError(error))
    }
  }

  /// 对自定义 OpenAI Base URL 同时执行静态安全约束与异步 DNS 公网 IP 核验。
  public static func validateAndVerifyCustomOpenAIBaseURL(
    _ rawBaseURL: String,
    resolver: any MailDNSResolving = POSIXMailDNSResolver(timeoutSeconds: 6),
    usesSystemProxy: (@Sendable (URL) -> Bool)? = nil
  ) async throws -> URL {
    let validated = try validateCustomOpenAIBaseURL(rawBaseURL)
    try await verifyResolvedIPsArePublic(
      for: validated,
      resolver: resolver,
      usesSystemProxy: usesSystemProxy
    )
    return validated
  }

  /// 复用共享公网端点守卫拦截回环、云元数据、特殊 IPv4/IPv6 网段与混淆数字主机。
  private static func rejectUnsafeHost(_ host: String) throws {
    if host.hasSuffix(".") {
      throw AIReviewError.invalidEndpoint("Host with trailing dot is blocked")
    }
    guard PublicEndpointNetworkGuard.isPublicHost(host) else {
      throw AIReviewError.invalidEndpoint(
        "Non-public, metadata, loopback, or obfuscated host '\(host)' is blocked"
      )
    }
  }
}

/// 抽象大模型 HTTP 与 OAuth 令牌请求使用的底层安全传输边界。
public protocol AIHTTPTransporting: Sendable {
  /// 发送已通过端点校验的 HTTPS 请求并返回完整响应字节与 HTTP 响应头。
  func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse)
}

/// 跟踪单次流式数据任务的响应头、有界缓冲区与一次性 continuation 状态。
private final class AIBoundedTaskState {
  var response: HTTPURLResponse?
  var buffer = Data()
  var continuation: CheckedContinuation<(Data, HTTPURLResponse), any Error>?

  /// 使用挂起的异步 continuation 初始化单次任务状态容器。
  init(continuation: CheckedContinuation<(Data, HTTPURLResponse), any Error>) {
    self.continuation = continuation
  }

  /// 原子取出并清空挂起 continuation，保证每条任务至多恢复一次。
  func takeContinuation() -> CheckedContinuation<(Data, HTTPURLResponse), any Error>? {
    let cont = continuation
    continuation = nil
    return cont
  }
}

/// 阻断全部 HTTP 3xx 重定向并在流式接收阶段实时限制响应体字节上限的会话代理。
private final class AIRedirectBlockingSessionDelegate:
  NSObject, URLSessionDataDelegate, @unchecked Sendable
{
  private let maxResponseBytes: Int
  private let lock = NSLock()
  private var states: [Int: AIBoundedTaskState] = [:]

  /// 使用单次响应允许的最大字节上限初始化会话代理。
  init(maxResponseBytes: Int) {
    self.maxResponseBytes = maxResponseBytes
  }

  /// 注册新启动的数据任务对应的有界缓冲与挂起回调。
  func register(
    taskIdentifier: Int,
    continuation: CheckedContinuation<(Data, HTTPURLResponse), any Error>
  ) {
    lock.withLock {
      states[taskIdentifier] = AIBoundedTaskState(continuation: continuation)
    }
  }

  /// 响应 Swift Task 取消并立即以 CancellationError 终止在途任务。
  func cancel(taskIdentifier: Int) {
    let cont: CheckedContinuation<(Data, HTTPURLResponse), any Error>? = lock.withLock {
      states.removeValue(forKey: taskIdentifier)?.takeContinuation()
    }
    cont?.resume(throwing: CancellationError())
  }

  /// 拒绝自动跟随任何 HTTP 3xx 重定向以防止凭证或请求体泄露给第三方主机。
  func urlSession(
    _ session: URLSession,
    task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest,
    completionHandler: @escaping @Sendable (URLRequest?) -> Void
  ) {
    completionHandler(nil)
  }

  /// 校验 HTTP 响应头：立即阻断 3xx 重定向（脱敏 Location）并拦截超限 Content-Length。
  func urlSession(
    _ session: URLSession,
    dataTask: URLSessionDataTask,
    didReceive response: URLResponse,
    completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void
  ) {
    guard let http = response as? HTTPURLResponse else {
      finish(
        taskIdentifier: dataTask.taskIdentifier,
        result: .failure(AIReviewError.invalidResponse("Non-HTTP response received"))
      )
      completionHandler(.cancel)
      return
    }
    if (300..<400).contains(http.statusCode) {
      let safeLocation = Self.sanitizedRedirectLocation(from: http)
      finish(
        taskIdentifier: dataTask.taskIdentifier,
        result: .failure(
          AIReviewError.redirectBlocked("HTTP \(http.statusCode) -> \(safeLocation)")
        )
      )
      completionHandler(.cancel)
      return
    }
    if http.expectedContentLength > Int64(maxResponseBytes) {
      finish(
        taskIdentifier: dataTask.taskIdentifier,
        result: .failure(AIReviewError.responseTooLarge(maxResponseBytes))
      )
      completionHandler(.cancel)
      return
    }
    lock.withLock {
      states[dataTask.taskIdentifier]?.response = http
    }
    completionHandler(.allow)
  }

  /// 流式累积响应数据分片，一旦超过字节上限立即取消任务并返回超限错误。
  func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
    let overflowed: CheckedContinuation<(Data, HTTPURLResponse), any Error>? = lock.withLock {
      guard let state = states[dataTask.taskIdentifier] else { return nil }
      if state.buffer.count + data.count > maxResponseBytes {
        states.removeValue(forKey: dataTask.taskIdentifier)
        return state.takeContinuation()
      }
      state.buffer.append(data)
      return nil
    }
    if let overflowed {
      dataTask.cancel()
      overflowed.resume(throwing: AIReviewError.responseTooLarge(maxResponseBytes))
    }
  }

  /// 处理数据任务完成或网络异常并交付严格脱敏后的结果。
  func urlSession(
    _ session: URLSession,
    task: URLSessionTask,
    didCompleteWithError error: (any Error)?
  ) {
    let outcome:
      (
        CheckedContinuation<(Data, HTTPURLResponse), any Error>?,
        Result<(Data, HTTPURLResponse), any Error>
      ) = lock.withLock {
        guard let state = states.removeValue(forKey: task.taskIdentifier) else {
          return (nil, .failure(CancellationError()))
        }
        let cont = state.takeContinuation()
        if let error {
          if (error as NSError).code == NSURLErrorCancelled {
            return (cont, .failure(CancellationError()))
          }
          return (
            cont,
            .failure(AIReviewError.networkFailure(AITokenRedactor.redactedError(error)))
          )
        }
        guard let http = state.response else {
          return (cont, .failure(AIReviewError.invalidResponse("Missing HTTP response")))
        }
        return (cont, .success((state.buffer, http)))
      }
    outcome.0?.resume(with: outcome.1)
  }

  /// 原子移除指定任务状态并恢复其挂起 continuation。
  private func finish(
    taskIdentifier: Int,
    result: Result<(Data, HTTPURLResponse), any Error>
  ) {
    let cont: CheckedContinuation<(Data, HTTPURLResponse), any Error>? = lock.withLock {
      states.removeValue(forKey: taskIdentifier)?.takeContinuation()
    }
    cont?.resume(with: result)
  }

  /// 提取并对 HTTP Location 重定向头执行 URL 与敏感凭据脱敏。
  private static func sanitizedRedirectLocation(from response: HTTPURLResponse) -> String {
    guard let raw = response.value(forHTTPHeaderField: "Location"), !raw.isEmpty else {
      return "unknown"
    }
    if let parsed = URL(string: raw) {
      return AITokenRedactor.redactedURL(parsed)
    }
    return AITokenRedactor.redact(raw)
  }
}

/// 基于无缓存无 Cookie 临时 URLSession、重定向阻断与 16 MiB 流式上限的 AI 安全传输实现。
public final class RedirectBlockingAIHTTPTransport: AIHTTPTransporting, Sendable {
  public static let defaultRequestTimeoutSeconds: TimeInterval = 60  // 单次 AI 请求读超时秒数
  public static let defaultResourceTimeoutSeconds: TimeInterval = 120  // 单次 AI 资源总超时秒数
  public static let maxResponseBytes = 16_777_216  // 单次 AI 响应体允许缓存的最大字节数（16 MiB）

  private let session: URLSession
  private let delegate: AIRedirectBlockingSessionDelegate
  private let dnsResolver: (any MailDNSResolving)?
  private let usesSystemProxy: (@Sendable (URL) -> Bool)?

  /// 创建启用零缓存、零 Cookie、阻断 3xx 重定向、自定义端点异步 DNS 校验与 16 MiB 上限的 AI 安全传输实例。
  public init(
    timeoutInterval: TimeInterval = defaultRequestTimeoutSeconds,
    resourceTimeoutInterval: TimeInterval = defaultResourceTimeoutSeconds,
    maxResponseBytes: Int = maxResponseBytes,
    protocolClasses: [AnyClass]? = nil,
    dnsResolver: (any MailDNSResolving)? = nil,
    usesSystemProxy: (@Sendable (URL) -> Bool)? = nil
  ) {
    let config = URLSessionConfiguration.ephemeral
    config.urlCache = nil
    config.httpCookieStorage = nil
    config.httpShouldSetCookies = false
    config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
    config.timeoutIntervalForRequest = timeoutInterval
    config.timeoutIntervalForResource = resourceTimeoutInterval
    config.waitsForConnectivity = false
    if let protocolClasses {
      config.protocolClasses = protocolClasses
    }
    let hasCustomProtocol = !(protocolClasses ?? []).isEmpty
    self.dnsResolver =
      dnsResolver ?? (hasCustomProtocol ? nil : POSIXMailDNSResolver(timeoutSeconds: 6))
    self.usesSystemProxy =
      usesSystemProxy
      ?? (dnsResolver == nil && !hasCustomProtocol
        ? PublicEndpointNetworkGuard.hasConfiguredSystemProxy
        : nil)
    let blockingDelegate = AIRedirectBlockingSessionDelegate(maxResponseBytes: maxResponseBytes)
    self.delegate = blockingDelegate
    self.session = URLSession(configuration: config, delegate: blockingDelegate, delegateQueue: nil)
  }

  /// 释放底层 URLSession 并打破对代理对象的强引用以防内存泄漏。
  deinit {
    session.finishTasksAndInvalidate()
  }

  /// 在发包前对非内置官方端点执行异步 DNS 安全校验并发送有界流式 HTTPS 请求，自动阻断重定向、超限与取消任务。
  public func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    if let dnsResolver {
      guard let url = request.url else {
        throw AIReviewError.invalidEndpoint("Missing request URL")
      }
      if !AIEndpointValidator.isOfficialAIHTTPSURL(url) {
        try await AIEndpointValidator.verifyResolvedIPsArePublic(
          for: url,
          resolver: dnsResolver,
          usesSystemProxy: usesSystemProxy
        )
      }
    }
    let task = session.dataTask(with: request)
    let taskID = task.taskIdentifier
    return try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { continuation in
        delegate.register(taskIdentifier: taskID, continuation: continuation)
        task.resume()
      }
    } onCancel: { [delegate] in
      task.cancel()
      delegate.cancel(taskIdentifier: taskID)
    }
  }
}
