// 提供远程云盘安全加固测试专用的 URLProtocol 替身、Keychain 间谍、回环触发器与 SQLite 审计工具。

import Foundation
import SQLite3
import Security
import Testing

@testable import OhMyMacCore

/// 保护 URLProtocol 静态桩状态与出站请求记录的线程安全容器。
private final class MockProtocolState: @unchecked Sendable {
  let lock = NSLock()
  var recordedURLs: [String] = []
  var requestHandler: (@Sendable (URLRequest) -> HardeningMockURLProtocol.MockProtocolReply)?
}

/// 线程安全的可变字符串盒，用于并发测试闭包捕获请求体文本。
final class LockedStringBox: @unchecked Sendable {
  private let lock = NSLock()
  private var value = ""

  /// 线程安全地写入最新文本内容。
  func set(_ next: String) {
    lock.withLock { value = next }
  }

  /// 线程安全地读取当前文本内容。
  func get() -> String {
    lock.withLock { value }
  }
}

/// 记录并拦截真实 URLSession 请求的自定义 URLProtocol，用于直接测试 RedirectBlockingCloudHTTPTransport。
final class HardeningMockURLProtocol: URLProtocol {
  private static let state = MockProtocolState()  // 保护静态测试桩状态与请求记录的线程安全容器

  /// 描述单次 URLProtocol 模拟应答的响应头与分片数据流。
  struct MockProtocolReply: Sendable {
    let statusCode: Int
    let headers: [String: String]
    let chunks: [Data]
  }

  /// 为当前测试安装协议处理器并清空历史出站请求记录。
  static func install(handler: @escaping @Sendable (URLRequest) -> MockProtocolReply) {
    state.lock.withLock {
      state.recordedURLs.removeAll()
      state.requestHandler = handler
    }
  }

  /// 清理测试桩处理器并返回已记录的出站请求列表。
  static func resetAndTakeRecordedURLs() -> [String] {
    state.lock.withLock {
      let copy = state.recordedURLs
      state.recordedURLs.removeAll()
      state.requestHandler = nil
      return copy
    }
  }

  /// 拦截所有测试域名与模拟 HTTPS 请求。
  override class func canInit(with request: URLRequest) -> Bool {
    true
  }

  /// 原样返回规范化请求。
  override class func canonicalRequest(for request: URLRequest) -> URLRequest {
    request
  }

  /// 向真实 URLSession 回调模拟 HTTP 响应与数据分片。
  override func startLoading() {
    guard let url = request.url else {
      client?.urlProtocol(self, didFailWithError: URLError(.badURL))
      return
    }
    let handler: (@Sendable (URLRequest) -> MockProtocolReply)? = Self.state.lock.withLock {
      Self.state.recordedURLs.append(url.absoluteString)
      return Self.state.requestHandler
    }
    guard let handler else {
      client?.urlProtocol(self, didFailWithError: URLError(.cancelled))
      return
    }
    let reply = handler(request)
    if let http = HTTPURLResponse(
      url: url,
      statusCode: reply.statusCode,
      httpVersion: "HTTP/1.1",
      headerFields: reply.headers
    ) {
      if (300..<400).contains(reply.statusCode),
        let loc = reply.headers["Location"],
        let redirectURL = URL(string: loc)
      {
        var redirectedReq = URLRequest(url: redirectURL)
        redirectedReq.httpMethod = "GET"
        client?.urlProtocol(self, wasRedirectedTo: redirectedReq, redirectResponse: http)
        client?.urlProtocol(self, didReceive: http, cacheStoragePolicy: .notAllowed)
        client?.urlProtocolDidFinishLoading(self)
        return
      }
      client?.urlProtocol(self, didReceive: http, cacheStoragePolicy: .notAllowed)
      for chunk in reply.chunks {
        client?.urlProtocol(self, didLoad: chunk)
      }
      client?.urlProtocolDidFinishLoading(self)
    } else {
      client?.urlProtocol(self, didFailWithError: URLError(.cannotParseResponse))
    }
  }

  /// 响应 URLSession 任务取消回调。
  override func stopLoading() {}
}

/// 捕获模拟 Keychain 属性字典并可模拟并发重复冲突的测试记录器。
final class KeychainSpyRecorder: @unchecked Sendable {
  private let lock = NSLock()
  var storedData: [String: Data] = [:]
  var lastUpdateAttributes: [String: Any] = [:]
  var lastAddQuery: [String: Any] = [:]
  var simulateDuplicateOnFirstAdd = false
  var updateCount = 0
  var addCount = 0

  /// 构造对接此记录器的内部 KeychainOperations 替身。
  func makeOperations() -> KeychainOperations {
    KeychainOperations(
      add: { [self] query in
        lock.withLock {
          addCount += 1
          let dict = (query as NSDictionary) as? [String: Any] ?? [:]
          lastAddQuery = dict
          let key = dict[kSecAttrAccount as String] as? String ?? ""
          if simulateDuplicateOnFirstAdd {
            simulateDuplicateOnFirstAdd = false
            return errSecDuplicateItem
          }
          if storedData[key] != nil {
            return errSecDuplicateItem
          }
          storedData[key] = dict[kSecValueData as String] as? Data
          return errSecSuccess
        }
      },
      copyMatching: { [self] query, result in
        lock.withLock {
          let dict = (query as NSDictionary) as? [String: Any] ?? [:]
          let key = dict[kSecAttrAccount as String] as? String ?? ""
          guard let data = storedData[key] else {
            return errSecItemNotFound
          }
          result?.pointee = data as CFData
          return errSecSuccess
        }
      },
      update: { [self] query, attrs in
        lock.withLock {
          updateCount += 1
          let queryDict = (query as NSDictionary) as? [String: Any] ?? [:]
          let attrsDict = (attrs as NSDictionary) as? [String: Any] ?? [:]
          lastUpdateAttributes = attrsDict
          let key = queryDict[kSecAttrAccount as String] as? String ?? ""
          if storedData[key] == nil && !simulateDuplicateOnFirstAdd && addCount == 0 {
            return errSecItemNotFound
          }
          if storedData[key] == nil && simulateDuplicateOnFirstAdd {
            return errSecItemNotFound
          }
          storedData[key] = attrsDict[kSecValueData as String] as? Data
          return errSecSuccess
        }
      },
      delete: { [self] query in
        lock.withLock {
          let dict = (query as NSDictionary) as? [String: Any] ?? [:]
          let key = dict[kSecAttrAccount as String] as? String ?? ""
          return storedData.removeValue(forKey: key) != nil ? errSecSuccess : errSecItemNotFound
        }
      }
    )
  }
}

/// 用于测试并发刷新的可控挂起 HTTP 传输替身。
final class CoalesceTestHTTPTransport: CloudHTTPTransporting, @unchecked Sendable {
  private let lock = NSLock()
  private var requestCount = 0
  private var firstRequestContinuation: CheckedContinuation<Void, Never>?
  private var releaseContinuation: CheckedContinuation<Void, Never>?
  private var isReleased = false

  /// 等待首个令牌刷新请求抵达网络边界。
  func waitForFirstRequest() async {
    await withCheckedContinuation { cont in
      lock.withLock {
        if requestCount > 0 {
          cont.resume()
        } else {
          firstRequestContinuation = cont
        }
      }
    }
  }

  /// 放行挂起的令牌刷新 HTTP 响应。
  func releaseResponse() {
    let cont: CheckedContinuation<Void, Never>? = lock.withLock {
      isReleased = true
      let pending = releaseContinuation
      releaseContinuation = nil
      return pending
    }
    cont?.resume()
  }

  /// 返回实际发出的 HTTP 请求总次数。
  func totalRequests() -> Int {
    lock.withLock { requestCount }
  }

  /// 挂起首个令牌刷新请求直至测试放行，返回轮换后的新访问与刷新令牌。
  func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    let arrived: CheckedContinuation<Void, Never>? = lock.withLock {
      requestCount += 1
      let pending = firstRequestContinuation
      firstRequestContinuation = nil
      return pending
    }
    arrived?.resume()
    await withCheckedContinuation { cont in
      let shouldResumeNow: Bool = lock.withLock {
        if isReleased { return true }
        releaseContinuation = cont
        return false
      }
      if shouldResumeNow {
        cont.resume()
      }
    }
    let url = try #require(request.url)
    let body =
      "{\"access_token\":\"eyJ_coalesced_new_tok\",\"refresh_token\":\"coalesced_rot_ref\",\"expires_in\":3600,\"token_type\":\"Bearer\"}"
    let http = try #require(
      HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)
    )
    return (Data(body.utf8), http)
  }
}

/// 捕获 Google Drive 外部浏览器打开请求并向本地回环端口回发真实 HTTP GET 的测试打开器。
final class LoopbackTriggerURLOpener: CloudOAuthExternalURLOpening, @unchecked Sendable {
  private let lock = NSLock()
  private var openedURLs: [URL] = []
  private var capturedCSPHeader: String?
  private var triggerTask: Task<Void, Never>?

  /// 确定性等待模拟浏览器收到回环 HTTP 响应后返回捕获的授权链接与 CSP 头。
  func waitForBrowserResponse() async -> (urls: [URL], csp: String?) {
    let task = lock.withLock { triggerTask }
    await task?.value
    return lock.withLock { (openedURLs, capturedCSPHeader) }
  }

  /// 记录授权 URL 并在后台向本地回环端口先请求 /favicon.ico 再投递真实 OAuth 回调。
  @MainActor
  func open(_ url: URL) -> Bool {
    lock.withLock { openedURLs.append(url) }
    guard
      let comps = URLComponents(url: url, resolvingAgainstBaseURL: false),
      let redirectRaw = comps.queryItems?.first(where: { $0.name == "redirect_uri" })?.value,
      let state = comps.queryItems?.first(where: { $0.name == "state" })?.value,
      let redirectComps = URLComponents(string: redirectRaw),
      let port = redirectComps.port
    else {
      return false
    }
    let session = URLSession(configuration: .ephemeral)
    let task = Task.detached { [weak self] in
      if let faviconURL = URL(string: "http://127.0.0.1:\(port)/favicon.ico") {
        _ = try? await session.data(from: faviconURL)
      }
      if let callbackURL = URL(
        string: "http://127.0.0.1:\(port)/oauth/callback?code=gd_loopback_code_42&state=\(state)"
      ) {
        if let (_, resp) = try? await session.data(from: callbackURL),
          let http = resp as? HTTPURLResponse
        {
          self?.lock.withLock {
            self?.capturedCSPHeader = http.value(forHTTPHeaderField: "Content-Security-Policy")
          }
        }
      }
      session.finishTasksAndInvalidate()
    }
    lock.withLock { triggerTask = task }
    return true
  }
}

/// 面向加固测试的简易可控 HTTP 传输替身。
final class HardeningStubTransport: CloudHTTPTransporting, @unchecked Sendable {
  private let handler: @Sendable (URLRequest) async throws -> (Data, HTTPURLResponse)

  /// 使用自定义请求处理器初始化传输替身。
  init(handler: @escaping @Sendable (URLRequest) async throws -> (Data, HTTPURLResponse)) {
    self.handler = handler
  }

  /// 执行测试处理器并返回响应。
  func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    try await handler(request)
  }
}

/// 面向加固测试的简易可控浏览器授权替身。
final class HardeningStubWebAuth: CloudOAuthWebAuthenticating, @unchecked Sendable {
  private let handler: @Sendable (URL) throws -> URL

  /// 使用回调 URL 生成器初始化浏览器替身。
  init(handler: @escaping @Sendable (URL) throws -> URL) {
    self.handler = handler
  }

  /// 返回测试构造的 OAuth 回调地址。
  func authenticate(url: URL, callbackScheme: String) async throws -> URL {
    try handler(url)
  }
}

/// 使用系统 SQLite3 C API 读取真实 ohmymac.db 全部指定表单元格并拼接为审计文本。
func dumpSQLiteTables(dbPath: String, tables: [String]) throws -> String {
  var db: OpaquePointer?
  guard sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READONLY, nil) == SQLITE_OK, let db else {
    throw RemoteCloudError.invalidResponse("Failed to open SQLite DB for audit")
  }
  defer { sqlite3_close(db) }
  var output = ""
  for table in tables {
    var stmt: OpaquePointer?
    guard sqlite3_prepare_v2(db, "SELECT * FROM \(table)", -1, &stmt, nil) == SQLITE_OK,
      let stmt
    else {
      continue
    }
    defer { sqlite3_finalize(stmt) }
    let colCount = sqlite3_column_count(stmt)
    while sqlite3_step(stmt) == SQLITE_ROW {
      for idx in 0..<colCount {
        if let cStr = sqlite3_column_text(stmt, idx) {
          output.append(String(cString: cStr))
          output.append(" ")
        }
      }
    }
  }
  return output
}
