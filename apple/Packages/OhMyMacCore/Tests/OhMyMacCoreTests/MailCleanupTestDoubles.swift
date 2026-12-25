// 提供邮箱清理安全与协议测试复用的 URLProtocol、Keychain 间谍、异步 DNS、IMAP 与 OAuth 替身。

import Foundation
import Security

@testable import OhMyMacCore

/// 保护邮箱退订 URLProtocol 静态桩状态与捕获请求的线程安全容器。
final class MailURLProtocolState: @unchecked Sendable {
  let lock = NSLock()
  var capturedRequests: [(method: String, url: String, contentType: String?, body: String)] = []
  var replyHandler: (@Sendable (URLRequest) -> MailMockHTTPReply)?
}

/// 描述单次邮箱退订 URLProtocol 模拟应答的响应码、响应头与分片流。
struct MailMockHTTPReply: Sendable {
  let statusCode: Int
  let headers: [String: String]
  let chunks: [Data]
}

/// 独立用于 `MailUnsubscribeClient` 安全测试的真实 `URLProtocol` 拦截器。
final class MailUnsubscribeMockURLProtocol: URLProtocol {
  private static let state = MailURLProtocolState()  // 保护静态退订协议桩与捕获请求列表的锁容器

  /// 安装本条测试用例的模拟 HTTP 应答处理器并清空历史捕获记录。
  static func install(handler: @escaping @Sendable (URLRequest) -> MailMockHTTPReply) {
    state.lock.withLock {
      state.capturedRequests.removeAll()
      state.replyHandler = handler
    }
  }

  /// 清理测试桩处理器并返回已记录的全部出站请求摘要。
  static func resetAndTakeRequests() -> [(
    method: String, url: String, contentType: String?, body: String
  )] {
    state.lock.withLock {
      let copy = state.capturedRequests
      state.capturedRequests.removeAll()
      state.replyHandler = nil
      return copy
    }
  }

  /// 拦截测试会话内的全部出站 HTTPS 退订请求。
  override class func canInit(with request: URLRequest) -> Bool { true }

  /// 原样返回规范化请求。
  override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

  /// 捕获请求方法、Content-Type 与表单正文（支持 `httpBodyStream`）并回传模拟响应或 302 重定向。
  override func startLoading() {
    guard let url = request.url else {
      client?.urlProtocol(self, didFailWithError: URLError(.badURL))
      return
    }
    let bodyString = Self.readRequestBody(from: request)
    let handler: (@Sendable (URLRequest) -> MailMockHTTPReply)? = Self.state.lock.withLock {
      Self.state.capturedRequests.append(
        (
          method: request.httpMethod ?? "",
          url: url.absoluteString,
          contentType: request.value(forHTTPHeaderField: "Content-Type"),
          body: bodyString
        ))
      return Self.state.replyHandler
    }
    guard let handler else {
      client?.urlProtocol(self, didFailWithError: URLError(.cancelled))
      return
    }
    let reply = handler(request)
    guard
      let http = HTTPURLResponse(
        url: url,
        statusCode: reply.statusCode,
        httpVersion: "HTTP/1.1",
        headerFields: reply.headers
      )
    else {
      client?.urlProtocol(self, didFailWithError: URLError(.cannotParseResponse))
      return
    }
    if (300..<400).contains(reply.statusCode),
      let location = reply.headers["Location"],
      let targetURL = URL(string: location)
    {
      let redirectReq = URLRequest(url: targetURL)
      client?.urlProtocol(self, wasRedirectedTo: redirectReq, redirectResponse: http)
      client?.urlProtocol(self, didReceive: http, cacheStoragePolicy: .notAllowed)
      client?.urlProtocolDidFinishLoading(self)
      return
    }
    client?.urlProtocol(self, didReceive: http, cacheStoragePolicy: .notAllowed)
    for chunk in reply.chunks {
      client?.urlProtocol(self, didLoad: chunk)
    }
    client?.urlProtocolDidFinishLoading(self)
  }

  /// 响应任务取消回调。
  override func stopLoading() {}

  /// 兼容读取 `URLRequest.httpBody` 与 `URLSession` 转换后的 `httpBodyStream`。
  private static func readRequestBody(from request: URLRequest) -> String {
    if let body = request.httpBody {
      return String(decoding: body, as: UTF8.self)
    }
    guard let stream = request.httpBodyStream else { return "" }
    stream.open()
    defer { stream.close() }
    var data = Data()
    var buf = [UInt8](repeating: 0, count: 4096)
    while stream.hasBytesAvailable {
      let read = stream.read(&buf, maxLength: buf.count)
      if read <= 0 { break }
      data.append(buf, count: read)
    }
    return String(decoding: data, as: UTF8.self)
  }
}

/// 捕获底层 Keychain 调用字典并可注入并发重复冲突的邮箱专用间谍记录器。
final class MailKeychainSpy: @unchecked Sendable {
  private let lock = NSLock()
  var addCount = 0
  var updateCount = 0
  var deleteCount = 0
  var simulateDuplicateOnFirstAdd = false
  var lastAddQuery: [String: Any] = [:]
  var lastUpdateAttributes: [String: Any] = [:]
  private var storage: [String: Data] = [:]

  /// 构造绑定当前间谍的 `MailKeychainOperations` 操作集。
  func makeOperations() -> MailKeychainOperations {
    MailKeychainOperations(
      add: { [self] query in
        lock.withLock {
          addCount += 1
          let dict = (query as NSDictionary) as? [String: Any] ?? [:]
          lastAddQuery = dict
          if simulateDuplicateOnFirstAdd && addCount == 1 {
            return errSecDuplicateItem
          }
          let acct = dict[kSecAttrAccount as String] as? String ?? ""
          if let data = dict[kSecValueData as String] as? Data {
            storage[acct] = data
          }
          return errSecSuccess
        }
      },
      copyMatching: { [self] query, resultPtr in
        lock.withLock {
          let dict = (query as NSDictionary) as? [String: Any] ?? [:]
          let acct = dict[kSecAttrAccount as String] as? String ?? ""
          guard let data = storage[acct] else { return errSecItemNotFound }
          resultPtr?.pointee = data as CFData
          return errSecSuccess
        }
      },
      update: { [self] query, attrs in
        lock.withLock {
          updateCount += 1
          let qDict = (query as NSDictionary) as? [String: Any] ?? [:]
          let aDict = (attrs as NSDictionary) as? [String: Any] ?? [:]
          lastUpdateAttributes = aDict
          let acct = qDict[kSecAttrAccount as String] as? String ?? ""
          if storage[acct] == nil && !(simulateDuplicateOnFirstAdd && addCount >= 1) {
            return errSecItemNotFound
          }
          if let data = aDict[kSecValueData as String] as? Data {
            storage[acct] = data
          }
          return errSecSuccess
        }
      },
      delete: { [self] query in
        lock.withLock {
          deleteCount += 1
          let dict = (query as NSDictionary) as? [String: Any] ?? [:]
          let acct = dict[kSecAttrAccount as String] as? String ?? ""
          let existed = storage.removeValue(forKey: acct) != nil
          return existed ? errSecSuccess : errSecItemNotFound
        }
      }
    )
  }
}

/// 模拟可控返回指定 IP 列表的异步前置 DNS 解析替身。
struct StubMailDNSResolver: MailDNSResolving {
  let ips: [String]

  /// 异步返回测试预设的 IP 地址列表。
  func resolveIPAddresses(for host: String) async throws -> [String] { ips }
}

/// 描述单条脚本 IMAP 响应帧（支持单行响应或多字面量段流式回放）。
struct ScriptedIMAPFrame: Sendable {
  let lines: [String]
  let literals: [Data]

  /// 构造单行文本（可选附带单块字面量与尾行）的快捷响应帧。
  init(line: String, literal: Data? = nil, trailing: String? = nil) {
    if let trailing {
      self.lines = [line, trailing]
    } else {
      self.lines = [line]
    }
    self.literals = literal.map { [$0] } ?? []
  }

  /// 构造携带多个 `{len}` 字面量与分段续行的复合 IMAP FETCH 响应帧。
  init(lines: [String], literals: [Data]) {
    self.lines = lines
    self.literals = literals
  }
}

/// 记录全部客户端发送的 IMAP 命令并回放可控多字面量服务端响应的假 TLS 会话替身。
final class ScriptedIMAPSession: MailIMAPWireSession, @unchecked Sendable {
  private let lock = NSLock()
  private var sentCommands: [String] = []
  private let responder: @Sendable (String) -> [ScriptedIMAPFrame]
  private var pendingLines: [String] = ["* OK [CAPABILITY IMAP4rev1 MOVE] Mock IMAPS ready"]
  private var pendingLiterals: [Data] = []
  var didClose = false

  /// 使用多帧响应脚本闭包初始化可控 IMAP 会话。
  init(responder: @escaping @Sendable (String) -> [ScriptedIMAPFrame]) {
    self.responder = responder
  }

  /// 返回客户端在本次会话中发送过的全部原始 IMAP 命令列表。
  func recordedCommands() -> [String] {
    lock.withLock { sentCommands }
  }

  /// 记录客户端命令并将脚本生成的服务端文本与字面量块排入读队列。
  func sendLine(_ line: String) async throws {
    let frames = responder(line)
    lock.withLock {
      sentCommands.append(line)
      for frame in frames {
        pendingLines.append(contentsOf: frame.lines)
        pendingLiterals.append(contentsOf: frame.literals)
      }
    }
  }

  /// 读取下一行服务端文本响应。
  func readLine() async throws -> String {
    try lock.withLock {
      guard !pendingLines.isEmpty else {
        throw MailCleanupError.imapConnectionFailed("Scripted IMAP response exhausted")
      }
      return pendingLines.removeFirst()
    }
  }

  /// 读取下一块服务端精确字节长度字面量。
  func readExact(bytes count: Int) async throws -> Data {
    try lock.withLock {
      guard !pendingLiterals.isEmpty else {
        throw MailCleanupError.imapConnectionFailed("Scripted IMAP literal exhausted")
      }
      return pendingLiterals.removeFirst()
    }
  }

  /// 标记会话已关闭。
  func close() async {
    lock.withLock { didClose = true }
  }
}

/// 记录每次 TLS 连接参数的假 IMAP 传输工厂替身。
final class ScriptedIMAPTransport: MailIMAPWireTransporting, @unchecked Sendable {
  private let lock = NSLock()
  private var sessions: [ScriptedIMAPSession] = []
  private let factory: @Sendable () -> ScriptedIMAPSession

  /// 初始化可记录连接历史的假 IMAP 传输工厂。
  init(factory: @escaping @Sendable () -> ScriptedIMAPSession) {
    self.factory = factory
  }

  /// 创建并返回新脚本会话。
  func connectTLS(
    host: String,
    port: UInt16,
    timeoutSeconds: TimeInterval
  ) async throws -> any MailIMAPWireSession {
    let session = factory()
    lock.withLock { sessions.append(session) }
    return session
  }

  /// 汇总返回历次会话中发出的全部 IMAP 命令行。
  func allSentCommands() -> [String] {
    lock.withLock { sessions.flatMap { $0.recordedCommands() } }
  }
}

/// 捕获系统浏览器授权 URL 并同步回灌本地回环回调 URL 的 Gmail BYO OAuth 测试协调器。
final class StubMailOAuthBrowserHarness:
  CloudOAuthLoopbackListening,
  CloudOAuthExternalURLOpening,
  @unchecked Sendable
{
  private let lock = NSLock()
  let redirectURI: String
  private let callbackBuilder: @Sendable (URL) -> URL
  private var capturedAuthURL: URL?

  /// 使用固定本地回环 URI 与回调 URL 构造器初始化 OAuth 测试替身。
  init(
    redirectURI: String = "http://127.0.0.1:49152/oauth/callback",
    callbackBuilder: @escaping @Sendable (URL) -> URL
  ) {
    self.redirectURI = redirectURI
    self.callbackBuilder = callbackBuilder
  }

  /// 启动模拟本地回环监听会话。
  func startSession(timeoutSeconds: TimeInterval) throws -> any CloudOAuthLoopbackSession {
    StubMailOAuthLoopbackSession(redirectURI: redirectURI) { [self] in
      let opened = lock.withLock { capturedAuthURL }
      guard let authURL = opened else {
        throw MailCleanupError.imapAuthFailed("Auth URL was never opened")
      }
      return callbackBuilder(authURL)
    }
  }

  /// 记录打开的授权 URL 并返回成功。
  @MainActor
  func open(_ url: URL) -> Bool {
    lock.withLock { capturedAuthURL = url }
    return true
  }
}

/// 承载单次模拟本地回环 OAuth 回调的会话替身。
private final class StubMailOAuthLoopbackSession: CloudOAuthLoopbackSession, @unchecked Sendable {
  let redirectURI: String
  private let provider: @Sendable () throws -> URL

  /// 初始化模拟回环会话。
  init(redirectURI: String, provider: @escaping @Sendable () throws -> URL) {
    self.redirectURI = redirectURI
    self.provider = provider
  }

  /// 立即返回由授权链接构造的回调 URL。
  func waitForCallbackURL() async throws -> URL {
    try provider()
  }

  /// 关闭模拟回环会话。
  func close() {}
}

/// 捕获并发 OAuth 令牌请求并支持异步屏障与可编程 JSON 响应的假 HTTP 传输层。
final class StubMailOAuthHTTPTransport: CloudHTTPTransporting, @unchecked Sendable {
  private let lock = NSLock()
  private var requests: [(url: String, body: String)] = []
  private let handler: @Sendable (URLRequest, Int) async throws -> (Int, Data)

  /// 使用异步响应处理器初始化假 OAuth HTTP 传输层。
  init(handler: @escaping @Sendable (URLRequest, Int) async throws -> (Int, Data)) {
    self.handler = handler
  }

  /// 记录请求体与路径并执行异步处理器返回 HTTP 响应。
  func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    let urlString = request.url?.absoluteString ?? ""
    let bodyString = String(decoding: request.httpBody ?? Data(), as: UTF8.self)
    let callIndex = lock.withLock { () -> Int in
      requests.append((url: urlString, body: bodyString))
      return requests.count
    }
    let (statusCode, data) = try await handler(request, callIndex)
    guard let url = request.url,
      let http = HTTPURLResponse(
        url: url,
        statusCode: statusCode,
        httpVersion: "HTTP/1.1",
        headerFields: ["Content-Type": "application/json"]
      )
    else {
      throw MailCleanupError.imapConnectionFailed("Invalid stub HTTP response")
    }
    return (data, http)
  }

  /// 返回历次发送的全部请求 URL 与表单正文快照。
  func recordedRequests() -> [(url: String, body: String)] {
    lock.withLock { requests }
  }
}
