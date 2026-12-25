// 验证邮箱 Keychain 属性契约、凭据全链路零明文落盘（SQLite/UserDefaults/日志）、RFC 8058 防 SSRF 与零正文 IMAP 指令。

import Foundation
import Security
import Testing

@testable import OhMyMacCore

/// 保护邮箱退订 URLProtocol 静态桩状态与捕获请求的线程安全容器。
private final class MailURLProtocolState: @unchecked Sendable {
  let lock = NSLock()
  var capturedRequests: [(method: String, url: String, contentType: String?, body: String)] = []
  var replyHandler: (@Sendable (URLRequest) -> MailMockHTTPReply)?
}

/// 描述单次邮箱退订 URLProtocol 模拟应答的响应码、响应头与分片流。
private struct MailMockHTTPReply: Sendable {
  let statusCode: Int
  let headers: [String: String]
  let chunks: [Data]
}

/// 独立用于 `MailUnsubscribeClient` 安全测试的真实 `URLProtocol` 拦截器。
private final class MailUnsubscribeMockURLProtocol: URLProtocol {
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
private final class MailKeychainSpy: @unchecked Sendable {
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

/// 模拟可控返回指定 IP 列表的前置 DNS 解析替身。
private struct StubMailDNSResolver: MailDNSResolving {
  let ips: [String]

  /// 返回测试预设的 IP 地址列表。
  func resolveIPAddresses(for host: String) throws -> [String] { ips }
}

/// 记录全部客户端发送的 IMAP 命令并回放可控服务端响应的假 TLS 会话替身。
final class ScriptedIMAPSession: MailIMAPWireSession, @unchecked Sendable {
  private let lock = NSLock()
  private var sentCommands: [String] = []
  private let responder: @Sendable (String) -> [(line: String, literal: Data?, trailing: String?)]
  private var pendingLines: [String] = ["* OK [CAPABILITY IMAP4rev1 MOVE] Mock IMAPS ready"]
  private var pendingLiterals: [Data] = []
  var didClose = false

  /// 使用响应脚本闭包初始化可控 IMAP 会话。
  init(
    responder: @escaping @Sendable (String) -> [(line: String, literal: Data?, trailing: String?)]
  ) {
    self.responder = responder
  }

  /// 返回客户端在本次会话中发送过的全部原始 IMAP 命令列表。
  func recordedCommands() -> [String] {
    lock.withLock { sentCommands }
  }

  /// 记录客户端命令并将脚本生成的服务端应答排入读队列。
  func sendLine(_ line: String) async throws {
    let replies = responder(line)
    lock.withLock {
      sentCommands.append(line)
      for item in replies {
        pendingLines.append(item.line)
        if let literal = item.literal {
          pendingLiterals.append(literal)
        }
        if let trailing = item.trailing {
          pendingLines.append(trailing)
        }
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

  /// 读取下一块服务端字面量字节块。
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

/// 覆盖邮箱 Keychain 契约、凭据脱敏、零正文 IMAP 约束、RFC 8058 防 SSRF 与真实 SQLite 全表审计。
@Suite(
  "Security: Email Cleanup Keychain, Zero-Body IMAP, RFC 8058 SSRF & SQLite Audit", .serialized)
struct MailCleanupSecurityTests {
  /// 验证 KeychainMailCredentialStore 强制本机独占无同步、update 不含主键属性、重复冲突重试与脱敏字符串化。
  @Test("KeychainMailCredentialStore enforces Security.framework contracts and redacts description")
  func keychainStoreContractAndRecordRedaction() throws {
    let spy = MailKeychainSpy()
    spy.simulateDuplicateOnFirstAdd = true
    let store = KeychainMailCredentialStore(
      serviceName: "dev.ohmymac.tests.mail.keychain",
      operations: spy.makeOperations()
    )
    let record = MailCredentialRecord(
      accountID: "acct_icloud_1",
      authKind: .imapPassword,
      appPassword: "abcd-efgh-ijkl-mnop-secret",
      oauthAccessToken: "ya29.secret_mail_access",
      oauthRefreshToken: "1//0g_secret_mail_refresh"
    )

    let textSurfaces = [
      String(describing: record),
      String(reflecting: record),
      record.description,
      record.debugDescription,
    ]
    for surface in textSurfaces {
      #expect(surface == MailCredentialRecord.redactedDescription)
      #expect(!surface.contains("abcd-efgh-ijkl-mnop-secret"))
      #expect(!surface.contains("ya29.secret_mail_access"))
      #expect(!surface.contains("1//0g_secret_mail_refresh"))
    }

    try store.save(record, forAccountID: "acct_icloud_1")
    #expect(spy.addCount == 1)
    #expect(spy.updateCount == 2)
    #expect(spy.lastUpdateAttributes[kSecAttrSynchronizable as String] == nil)
    #expect(spy.lastUpdateAttributes[kSecClass as String] == nil)
    #expect(spy.lastUpdateAttributes[kSecAttrService as String] == nil)
    #expect(spy.lastUpdateAttributes[kSecAttrAccount as String] == nil)
    #expect(spy.lastUpdateAttributes[kSecValueData as String] != nil)
    #expect(
      (spy.lastAddQuery[kSecAttrAccessible as String] as? String)
        == (kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
    )
    #expect((spy.lastAddQuery[kSecAttrSynchronizable as String] as? Bool) == false)

    #expect(try store.load(forAccountID: "acct_icloud_1") == record)
    try store.delete(forAccountID: "acct_icloud_1")
    #expect(try store.load(forAccountID: "acct_icloud_1") == nil)
  }

  /// 验证真实 URLProtocol 下 MailUnsubscribeClient 发送 RFC 8058 POST、阻断 302 SSRF、拦截私有 DNS 与超 1 MiB 响应体。
  @Test("Real URLProtocol MailUnsubscribeClient enforces RFC 8058 POST, blocks 302 SSRF & >1 MiB")
  func realURLProtocolRFC8058AndSSRFBlocking() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let publicClient = MailUnsubscribeClient(
      engine: engine,
      dnsResolver: StubMailDNSResolver(ips: ["93.184.216.34"]),
      protocolClasses: [MailUnsubscribeMockURLProtocol.self]
    )
    let validTarget = MailUnsubscribeTarget(
      httpsURL: "https://unsub.example.com/rfc8058/user42",
      oneClickPostBody: "List-Unsubscribe=One-Click",
      supportsRFC8058OneClick: true
    )

    MailUnsubscribeMockURLProtocol.install { _ in
      MailMockHTTPReply(statusCode: 200, headers: [:], chunks: [Data("ok".utf8)])
    }
    let result = try await publicClient.executeOneClickUnsubscribe(
      senderEmail: "promo@example.com",
      target: validTarget
    )
    let sent = MailUnsubscribeMockURLProtocol.resetAndTakeRequests()
    #expect(result.succeeded)
    #expect(sent.count == 1)
    #expect(sent[0].method == "POST")
    #expect(sent[0].contentType == "application/x-www-form-urlencoded")
    #expect(sent[0].body == "List-Unsubscribe=One-Click")

    for evilRedirect in ["http://127.0.0.1/admin", "https://169.254.169.254/latest/meta-data/"] {
      MailUnsubscribeMockURLProtocol.install { _ in
        MailMockHTTPReply(statusCode: 302, headers: ["Location": evilRedirect], chunks: [])
      }
      var blocked = false
      do {
        _ = try await publicClient.executeOneClickUnsubscribe(
          senderEmail: "promo@example.com",
          target: validTarget
        )
      } catch let err as MailCleanupError {
        if case .redirectBlocked = err { blocked = true }
      }
      let redirectSent = MailUnsubscribeMockURLProtocol.resetAndTakeRequests()
      #expect(blocked)
      #expect(redirectSent.count == 1)
    }

    let privateDNSClient = MailUnsubscribeClient(
      engine: engine,
      dnsResolver: StubMailDNSResolver(ips: ["93.184.216.34", "169.254.169.254"]),
      protocolClasses: [MailUnsubscribeMockURLProtocol.self]
    )
    MailUnsubscribeMockURLProtocol.install { _ in
      MailMockHTTPReply(statusCode: 200, headers: [:], chunks: [])
    }
    var dnsBlocked = false
    do {
      _ = try await privateDNSClient.executeOneClickUnsubscribe(
        senderEmail: "promo@example.com",
        target: validTarget
      )
    } catch let err as MailCleanupError {
      if case .unsubscribeSSRFBlocked = err { dnsBlocked = true }
    }
    #expect(dnsBlocked)
    #expect(MailUnsubscribeMockURLProtocol.resetAndTakeRequests().isEmpty)

    let hugeChunk = Data(repeating: 0x42, count: 600_000)
    MailUnsubscribeMockURLProtocol.install { _ in
      MailMockHTTPReply(statusCode: 200, headers: [:], chunks: [hugeChunk, hugeChunk])
    }
    var tooLarge = false
    do {
      _ = try await publicClient.executeOneClickUnsubscribe(
        senderEmail: "promo@example.com",
        target: validTarget
      )
    } catch let err as MailCleanupError {
      tooLarge = (err == .responseTooLarge(MailUnsubscribeClient.maxResponseBytes))
    }
    _ = MailUnsubscribeMockURLProtocol.resetAndTakeRequests()
    #expect(tooLarge)

    let nonOneClick = MailUnsubscribeTarget(
      httpsURL: "https://unsub.example.com/manual",
      oneClickPostBody: nil,
      supportsRFC8058OneClick: false
    )
    var rejectedNonOneClick = false
    do {
      _ = try await publicClient.executeOneClickUnsubscribe(
        senderEmail: "promo@example.com",
        target: nonOneClick
      )
    } catch let err as MailCleanupError {
      rejectedNonOneClick = (err == .unsubscribeNotOneClick)
    }
    #expect(rejectedNonOneClick)
  }

  /// 验证 IMAPS 客户端仅发送零正文 `BODY.PEEK[HEADER.FIELDS ...]` 与可逆 `UID MOVE`，绝不请求正文或 `EXPUNGE`，且 SQLite/UserDefaults 零密码。
  @Test("Zero-body IMAP commands, reversible move, disconnect wipe & SQLite/UserDefaults audit")
  func zeroBodyIMAPAndFullSecretLeakageAudit() async throws {
    let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(
      "omm-mail-sec-audit-\(UUID().uuidString)",
      isDirectory: true
    )
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let dbURL = tempDir.appendingPathComponent("ohmymac.db")
    let engine = try RustOhMyMacEngine(databasePath: dbURL.path)
    let suiteName = "dev.ohmymac.tests.mail.sec.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suiteName))
    defer { defaults.removePersistentDomain(forName: suiteName) }

    let secretPassword = "icloud-app-pw-SUPER-SECRET-9911"
    let secretSubject = "SecretSubjectNeverInSQLite"
    let imapTransport = Self.makeAuditedIMAPTransport(subject: secretSubject)
    let credStore = InMemoryMailCredentialStore()
    let service = LiveMailCleanupService(
      engine: engine,
      profileStore: MailAccountProfileStore(userDefaults: defaults),
      credentialStore: credStore,
      imapClient: MailIMAPClient(engine: engine, transport: imapTransport),
      unsubscribeClient: MailUnsubscribeClient(
        engine: engine,
        dnsResolver: StubMailDNSResolver(ips: ["93.184.216.34"]),
        protocolClasses: [MailUnsubscribeMockURLProtocol.self]
      ),
      nowProvider: { 1_766_550_000 }
    )

    let snap = try await service.addAccount(
      config: MailServerConfig(
        preset: .iCloud,
        email: "audit@icloud.com",
        imapHost: "imap.mail.me.com",
        imapPort: 993,
        tlsRequired: true
      ),
      appPassword: secretPassword,
      oauthClientID: nil
    )
    let report = try await service.scanAccount(accountID: snap.id, config: MailScanConfig())
    #expect(report.senderGroups.count == 1)
    let moveResult = try await service.executeCleanupAction(
      accountID: snap.id,
      messages: report.senderGroups[0].messages,
      action: .moveToTrash
    )
    #expect(moveResult.succeededCount == 1)

    let commands = imapTransport.allSentCommands()
    #expect(commands.contains { $0.contains("BODY.PEEK[HEADER.FIELDS") })
    #expect(commands.contains { $0.contains("UID MOVE 7 \"Deleted Messages\"") })
    #expect(!commands.contains { $0.uppercased().contains("BODY[TEXT]") })
    #expect(!commands.contains { $0.uppercased().contains("EXPUNGE") })

    let defaultsBlob = String(describing: defaults.dictionaryRepresentation())
    #expect(!defaultsBlob.contains(secretPassword))
    try Self.assertSQLiteZeroLeak(
      dbPath: dbURL.path,
      forbiddenStrings: [secretPassword, secretSubject]
    )

    try await service.disconnectAndWipeAccount(accountID: snap.id)
    #expect(try credStore.load(forAccountID: snap.id) == nil)
    #expect(service.cachedReport(for: snap.id) == nil)
    #expect(await service.accountSnapshots().isEmpty)
  }

  /// 构造支持零正文头部拉取与可逆 `UID MOVE` 的可控假 IMAP 服务器传输层。
  private static func makeAuditedIMAPTransport(subject: String) -> ScriptedIMAPTransport {
    let headerLines = [
      "From: \"MegaStore\" <deals@megastore.example.com>",
      "Subject: \(subject)",
      "Date: Mon, 01 Sep 2025 10:00:00 +0000",
      "Message-ID: <m1@megastore.example.com>",
      "List-Unsubscribe: <https://unsub.megastore.example.com/u/1>",
      "List-Unsubscribe-Post: List-Unsubscribe=One-Click",
      "",
    ]
    let headerBlock = Data(headerLines.joined(separator: "\r\n").utf8)
    return ScriptedIMAPTransport {
      let currentMailbox = LockedStringBox()
      return ScriptedIMAPSession { command in
        let tag = String(command.split(separator: " ").first ?? "")
        if command.contains(" EXAMINE ") || command.contains(" SELECT ") {
          currentMailbox.set(command)
          return [(line: "\(tag) OK mailbox opened", literal: nil, trailing: nil)]
        }
        if command.contains(" CAPABILITY") {
          return [
            (line: "* CAPABILITY IMAP4rev1 MOVE", literal: nil, trailing: nil),
            (line: "\(tag) OK CAPABILITY completed", literal: nil, trailing: nil),
          ]
        }
        if command.contains(" UID SEARCH ALL") {
          let isInbox = currentMailbox.get().contains("\"INBOX\"")
          return [
            (line: isInbox ? "* SEARCH 7" : "* SEARCH", literal: nil, trailing: nil),
            (line: "\(tag) OK SEARCH completed", literal: nil, trailing: nil),
          ]
        }
        if command.contains(" UID FETCH ") {
          return [
            (
              line:
                "* 1 FETCH (UID 7 FLAGS () RFC822.SIZE 420000 BODYSTRUCTURE (\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 400 8) BODY[HEADER.FIELDS (FROM SUBJECT DATE MESSAGE-ID LIST-UNSUBSCRIBE LIST-UNSUBSCRIBE-POST AUTO-SUBMITTED PRECEDENCE)] {\(headerBlock.count)}",
              literal: headerBlock,
              trailing: ")"
            ),
            (line: "\(tag) OK FETCH completed", literal: nil, trailing: nil),
          ]
        }
        return [(line: "\(tag) OK done", literal: nil, trailing: nil)]
      }
    }
  }

  /// 全表与原始磁盘字节审计真实 SQLite 数据库文件，确认零密码、零令牌与零邮件主题残留。
  private static func assertSQLiteZeroLeak(
    dbPath: String,
    forbiddenStrings: [String]
  ) throws {
    let tables = [
      "activity_events",
      "ignore_rules",
      "smart_care_preferences",
      "scan_snapshots",
      "privacy_cookie_whitelist",
    ]
    let dump = try dumpSQLiteTables(dbPath: dbPath, tables: tables)
    #expect(dump.contains("mail_move_to_trash"))
    for forbidden in forbiddenStrings {
      #expect(!dump.contains(forbidden))
    }
    for suffix in ["", "-wal", "-shm"] {
      let fileURL = URL(fileURLWithPath: dbPath + suffix)
      if let rawBytes = try? Data(contentsOf: fileURL) {
        for forbidden in forbiddenStrings {
          #expect(rawBytes.range(of: Data(forbidden.utf8)) == nil)
        }
      }
    }
  }
}
