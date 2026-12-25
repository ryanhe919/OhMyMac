// 提供无缓存、无 Cookie、阻断 3xx 重定向且流式限制 16 MiB 响应体上限的云盘安全 HTTP 传输层。

import Foundation

/// 抽象第三方云盘 OAuth 与 REST API 请求所使用的底层 HTTP 安全传输通道。
public protocol CloudHTTPTransporting: Sendable {
  /// 发送已通过白名单校验的 HTTPS 请求并返回原始响应数据与 HTTP 响应头。
  func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse)
}

/// 跟踪单次流式数据任务的响应头、有界缓冲区与一次性 continuation 状态。
private final class BoundedTaskState {
  var response: HTTPURLResponse?
  var buffer = Data()
  var continuation: CheckedContinuation<(Data, HTTPURLResponse), any Error>?

  /// 使用挂起的异步 continuation 初始化单次流式传输状态。
  init(continuation: CheckedContinuation<(Data, HTTPURLResponse), any Error>) {
    self.continuation = continuation
  }

  /// 原子取出并清空挂起的 continuation，保证每条任务至多恢复一次。
  func takeContinuation() -> CheckedContinuation<(Data, HTTPURLResponse), any Error>? {
    let cont = continuation
    continuation = nil
    return cont
  }
}

/// 阻断全部 HTTP 3xx 自动重定向并在流式接收阶段实时限制 16 MiB 上限的 URLSession 代理。
private final class RedirectBlockingSessionDelegate:
  NSObject, URLSessionDataDelegate, @unchecked Sendable
{
  private let maxResponseBytes: Int
  private let lock = NSLock()
  private var states: [Int: BoundedTaskState] = [:]

  /// 使用最大允许响应体字节数初始化安全会话代理。
  init(maxResponseBytes: Int) {
    self.maxResponseBytes = maxResponseBytes
  }

  /// 注册新启动的数据任务对应的有界状态容器。
  func register(
    taskIdentifier: Int,
    continuation: CheckedContinuation<(Data, HTTPURLResponse), any Error>
  ) {
    lock.withLock {
      states[taskIdentifier] = BoundedTaskState(continuation: continuation)
    }
  }

  /// 响应 Swift Task 取消并立即以 CancellationError 终止在途数据任务。
  func cancel(taskIdentifier: Int) {
    let cont: CheckedContinuation<(Data, HTTPURLResponse), any Error>? = lock.withLock {
      states.removeValue(forKey: taskIdentifier)?.takeContinuation()
    }
    cont?.resume(throwing: CancellationError())
  }

  /// 始终拒绝跟随 HTTP 重定向以便调用方识别 3xx 状态并按安全策略阻断。
  func urlSession(
    _ session: URLSession,
    task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest,
    completionHandler: @escaping @Sendable (URLRequest?) -> Void
  ) {
    completionHandler(nil)
  }

  /// 校验 HTTP 响应头：立即阻断 3xx 重定向（先脱敏 Location）并拦截超长 Content-Length。
  func urlSession(
    _ session: URLSession,
    dataTask: URLSessionDataTask,
    didReceive response: URLResponse,
    completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void
  ) {
    guard let http = response as? HTTPURLResponse else {
      finish(
        taskIdentifier: dataTask.taskIdentifier,
        result: .failure(
          RemoteCloudError.invalidResponse("Non-HTTP response received from cloud provider")
        )
      )
      completionHandler(.cancel)
      return
    }
    if (300..<400).contains(http.statusCode) {
      let safeLocation = Self.sanitizedRedirectLocation(from: http)
      finish(
        taskIdentifier: dataTask.taskIdentifier,
        result: .failure(
          RemoteCloudError.redirectBlocked("HTTP \(http.statusCode) -> \(safeLocation)")
        )
      )
      completionHandler(.cancel)
      return
    }
    if http.expectedContentLength > Int64(maxResponseBytes) {
      finish(
        taskIdentifier: dataTask.taskIdentifier,
        result: .failure(RemoteCloudError.responseTooLarge(maxResponseBytes))
      )
      completionHandler(.cancel)
      return
    }
    lock.withLock {
      states[dataTask.taskIdentifier]?.response = http
    }
    completionHandler(.allow)
  }

  /// 流式累积响应体分片，一旦超过最大允许字节上限立即取消任务并 fail-closed 报错。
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
      overflowed.resume(throwing: RemoteCloudError.responseTooLarge(maxResponseBytes))
    }
  }

  /// 处理数据任务正常结束或网络错误并交付脱敏后的结果。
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
            .failure(RemoteCloudError.networkFailure(CloudTokenRedactor.redactedError(error)))
          )
        }
        guard let http = state.response else {
          return (
            cont,
            .failure(RemoteCloudError.invalidResponse("Missing HTTP response from cloud provider"))
          )
        }
        return (cont, .success((state.buffer, http)))
      }
    outcome.0?.resume(with: outcome.1)
  }

  /// 原子移除任务状态并恢复其挂起的 continuation。
  private func finish(
    taskIdentifier: Int,
    result: Result<(Data, HTTPURLResponse), any Error>
  ) {
    let cont: CheckedContinuation<(Data, HTTPURLResponse), any Error>? = lock.withLock {
      states.removeValue(forKey: taskIdentifier)?.takeContinuation()
    }
    cont?.resume(with: result)
  }

  /// 在构造重定向阻断错误前先对 Location 响应头执行 URL 与令牌脱敏。
  private static func sanitizedRedirectLocation(from response: HTTPURLResponse) -> String {
    guard let raw = response.value(forHTTPHeaderField: "Location"), !raw.isEmpty else {
      return "unknown"
    }
    if let parsed = URL(string: raw) {
      return CloudTokenRedactor.redactedURL(parsed)
    }
    return CloudTokenRedactor.redact(raw)
  }
}

/// 基于无缓存无 Cookie 临时 URLSession、重定向阻断与 16 MiB 流式上限的生产级安全 HTTPS 传输实现。
public final class RedirectBlockingCloudHTTPTransport: CloudHTTPTransporting, Sendable {
  public static let defaultRequestTimeoutSeconds: TimeInterval = 30  // 单次云盘 HTTPS 请求超时秒数
  public static let maxResponseBytes = 16 * 1024 * 1024  // 单次 HTTP 响应体允许缓存的最大字节数（16 MiB）
  private static let resourceTimeoutSeconds: TimeInterval = 60  // 单次云盘资源传输超时秒数

  private let session: URLSession
  private let delegate: RedirectBlockingSessionDelegate

  /// 创建启用零缓存、零 Cookie、零重定向与 16 MiB 流式响应上限的安全传输实例。
  public init(
    timeoutInterval: TimeInterval = defaultRequestTimeoutSeconds,
    maxResponseBytes: Int = maxResponseBytes,
    protocolClasses: [AnyClass]? = nil
  ) {
    let config = URLSessionConfiguration.ephemeral
    config.urlCache = nil
    config.httpCookieStorage = nil
    config.httpShouldSetCookies = false
    config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
    config.timeoutIntervalForRequest = timeoutInterval
    config.timeoutIntervalForResource = Self.resourceTimeoutSeconds
    config.waitsForConnectivity = false
    if let protocolClasses {
      config.protocolClasses = protocolClasses
    }
    let blockingDelegate = RedirectBlockingSessionDelegate(maxResponseBytes: maxResponseBytes)
    self.delegate = blockingDelegate
    self.session = URLSession(configuration: config, delegate: blockingDelegate, delegateQueue: nil)
  }

  /// 释放底层 URLSession 并打破会话对代理对象的强引用以防内存泄漏。
  deinit {
    session.finishTasksAndInvalidate()
  }

  /// 发送有界流式 HTTPS 请求，自动阻断 3xx 重定向、响应体超限与取消任务。
  public func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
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
