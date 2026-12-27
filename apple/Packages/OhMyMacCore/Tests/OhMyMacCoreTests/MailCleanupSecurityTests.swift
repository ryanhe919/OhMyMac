// 验证邮箱 Keychain 契约、凭据全链路零明文落盘、CRLF/SOH 命令注入阻断、IMAPS/RFC8058 防 SSRF 与自脱敏错误。

import Foundation
import Security
import Testing

@testable import OhMyMacCore

/// 覆盖邮箱 Keychain 契约、凭据脱敏、防 CRLF/SOH 注入、防 SSRF、零正文 IMAP 与真实 SQLite 全表审计。
@Suite(
  "Security: Email Cleanup Keychain, Injection, IMAPS/RFC8058 SSRF & SQLite Audit", .serialized)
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

  /// 验证 IMAP LOGIN CRLF 密码注入与 XOAUTH2 SOH 令牌注入在发出任何网络字节前强制阻断。
  @Test("IMAP LOGIN CRLF injection and XOAUTH2 SOH token injection fail closed before wire send")
  func imapCRLFAndXOAuth2SOHInjectionFailClosed() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let transport = ScriptedIMAPTransport {
      ScriptedIMAPSession { command in
        let tag = String(command.split(separator: " ").first ?? "")
        return [ScriptedIMAPFrame(line: "\(tag) OK done")]
      }
    }
    let client = MailIMAPClient(engine: engine, transport: transport)
    let suiteName = "dev.ohmymac.tests.mail.crlf.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suiteName))
    defer { defaults.removePersistentDomain(forName: suiteName) }
    let credStore = InMemoryMailCredentialStore()
    let service = LiveMailCleanupService(
      engine: engine,
      profileStore: MailAccountProfileStore(userDefaults: defaults),
      credentialStore: credStore,
      imapClient: client
    )

    let config = MailServerConfig(
      preset: .iCloud,
      email: "safe@icloud.com",
      imapHost: "imap.mail.me.com",
      imapPort: 993,
      tlsRequired: true
    )

    for evilPassword in ["pass\r\nA999 LOGOUT", "pass\nINJECT", "pass\0null", "pässword"] {
      var serviceBlocked = false
      do {
        _ = try await service.addAccount(
          config: config,
          appPassword: evilPassword,
          oauthClientID: nil
        )
      } catch let err as MailCleanupError {
        if case .invalidConfig = err { serviceBlocked = true }
      }
      #expect(serviceBlocked)

      var clientBlocked = false
      do {
        try await client.verifyConnection(
          config: config,
          credential: MailCredentialRecord(
            accountID: "acct",
            authKind: .imapPassword,
            appPassword: evilPassword
          )
        )
      } catch let err as MailCleanupError {
        if case .imapProtocolError = err { clientBlocked = true }
      }
      #expect(clientBlocked)
    }

    let gmailConfig = MailServerConfig(
      preset: .gmailOAuthByo,
      email: "safe@gmail.com",
      imapHost: "imap.gmail.com",
      imapPort: 993,
      tlsRequired: true
    )
    for evilToken in ["ya29.ok\u{01}auth=Bearer spoof", "ya29.bad\r\nLOGOUT", "ya29.space token"] {
      var xoauthBlocked = false
      do {
        try await client.verifyConnection(
          config: gmailConfig,
          credential: MailCredentialRecord(
            accountID: "acct_oauth",
            authKind: .gmailXOAuth2Byo,
            oauthAccessToken: evilToken
          )
        )
      } catch let err as MailCleanupError {
        if case .imapAuthFailed = err { xoauthBlocked = true }
      }
      #expect(xoauthBlocked)
    }

    #expect(transport.allSentCommands().isEmpty)
    #expect(await service.accountSnapshots().isEmpty)
  }

  /// 验证自定义 IMAPS 传输层阻断全部明文端口与解析至内网/环回/6to4/Teredo/RFC9637 IP 的 DNS SSRF。
  @Test("NetworkFrameworkIMAPSClient blocks forbidden plaintext ports and DNS-to-private-IP SSRF")
  func imapsTransportBlocksPlaintextPortsAndDNSSSRF() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let publicClient = NetworkFrameworkIMAPSClient(
      engine: engine,
      dnsResolver: StubMailDNSResolver(ips: ["93.184.216.34"])
    )
    for badPort: UInt16 in [0, 25, 80, 110, 143] {
      var rejected = false
      do {
        _ = try await publicClient.connectTLS(
          host: "mail.example.com",
          port: badPort,
          timeoutSeconds: 2
        )
      } catch let err as MailCleanupError {
        if case .invalidConfig = err { rejected = true }
      }
      #expect(rejected)
    }

    let blockedIPBatches: [[String]] = [
      ["127.0.0.1"],
      ["169.254.169.254"],
      ["93.184.216.34", "10.0.0.8"],
      ["2002:7f00:0001::1"],
      ["2001:0000:4136:e378::1"],
      ["2001:0010::1"],
      ["3fff::1"],
    ]
    for ips in blockedIPBatches {
      let ssrfClient = NetworkFrameworkIMAPSClient(
        engine: engine,
        dnsResolver: StubMailDNSResolver(ips: ips)
      )
      var blocked = false
      do {
        _ = try await ssrfClient.connectTLS(
          host: "rebind.example.com",
          port: 993,
          timeoutSeconds: 2
        )
      } catch let err as MailCleanupError {
        if case .invalidConfig = err { blocked = true }
      }
      #expect(blocked)
    }

    let emptyDNSClient = NetworkFrameworkIMAPSClient(
      engine: engine,
      dnsResolver: StubMailDNSResolver(ips: [])
    )
    var emptyBlocked = false
    do {
      _ = try await emptyDNSClient.connectTLS(
        host: "empty.example.com",
        port: 993,
        timeoutSeconds: 2
      )
    } catch let err as MailCleanupError {
      if case .imapConnectionFailed = err { emptyBlocked = true }
    }
    #expect(emptyBlocked)
  }

  /// 验证 MailCleanupError 自身 description/debugDescription/localizedDescription 始终脱敏密码与令牌。
  @Test("MailCleanupError self-redacts LOGIN passwords and Bearer tokens on every string surface")
  func mailCleanupErrorSelfRedactsCredentials() {
    let secretPW = "SecretMailPass9988"
    let secretToken = "ya29.SuperSecretOAuthToken99"
    let err1 = MailCleanupError.imapAuthFailed(
      "A001 LOGIN \"alice@icloud.com\" \"\(secretPW)\" NO invalid credentials"
    )
    let err2 = MailCleanupError.imapConnectionFailed(
      "Failed with Authorization: Bearer \(secretToken) and AUTHENTICATE XOAUTH2 dXNlcj1h"
    )
    for text in [
      err1.description, err1.debugDescription, err1.localizedDescription,
      err2.description, err2.debugDescription, err2.localizedDescription,
    ] {
      #expect(!text.contains(secretPW))
      #expect(!text.contains(secretToken))
      #expect(!text.contains("dXNlcj1h"))
      #expect(text.contains("[REDACTED]"))
    }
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
    #expect(commands.contains { $0.contains("UID SEARCH UNDELETED") })
    #expect(commands.contains { $0.contains("X-AUTO-RESPONSE-SUPPRESS") })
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
          return [ScriptedIMAPFrame(line: "\(tag) OK mailbox opened")]
        }
        if command.contains(" CAPABILITY") {
          return [
            ScriptedIMAPFrame(line: "* CAPABILITY IMAP4rev1 MOVE"),
            ScriptedIMAPFrame(line: "\(tag) OK CAPABILITY completed"),
          ]
        }
        if command.contains(" UID SEARCH UNDELETED") {
          let isInbox = currentMailbox.get().contains("\"INBOX\"")
          return [
            ScriptedIMAPFrame(line: isInbox ? "* SEARCH 7" : "* SEARCH"),
            ScriptedIMAPFrame(line: "\(tag) OK SEARCH completed"),
          ]
        }
        if command.contains(" UID FETCH ") {
          return [
            ScriptedIMAPFrame(
              line:
                "* 1 FETCH (UID 7 FLAGS () RFC822.SIZE 420000 BODYSTRUCTURE (\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 400 8) BODY[HEADER.FIELDS (FROM SUBJECT DATE MESSAGE-ID LIST-UNSUBSCRIBE LIST-UNSUBSCRIBE-POST AUTO-SUBMITTED PRECEDENCE X-AUTO-RESPONSE-SUPPRESS)] {\(headerBlock.count)}",
              literal: headerBlock,
              trailing: ")"
            ),
            ScriptedIMAPFrame(line: "\(tag) OK FETCH completed"),
          ]
        }
        return [ScriptedIMAPFrame(line: "\(tag) OK done")]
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

  /// 验证 IP 钉扎退订传输的 HTTP 报文构造防注入、3xx 重定向与超限响应解析及 IMAP 恶意续行炸弹拦截。
  @Test("PinnedIPHTTPSPostTransport wire format/response bounds and IMAP continuation bomb guard")
  func pinnedUnsubscribeHTTPFormatAndIMAPContinuationBombGuard() async throws {
    let url = try #require(URL(string: "https://unsub.example.com/rfc8058/one-click?id=42"))
    let wire = try PinnedIPHTTPSPostTransport.buildHTTPPostRequest(
      url: url,
      host: "unsub.example.com",
      body: Data(MailUnsubscribeClient.oneClickPostBody.utf8),
      userAgent: "OhMyMac-RFC8058-Unsubscribe/1.0"
    )
    let wireText = String(decoding: wire, as: UTF8.self)
    #expect(wireText.hasPrefix("POST /rfc8058/one-click?id=42 HTTP/1.1\r\n"))
    #expect(wireText.contains("Host: unsub.example.com\r\n"))
    #expect(wireText.contains("Connection: close\r\n"))
    #expect(wireText.hasSuffix("List-Unsubscribe=One-Click"))

    #expect(throws: MailCleanupError.self) {
      _ = try PinnedIPHTTPSPostTransport.buildHTTPPostRequest(
        url: url,
        host: "evil.example.com\r\nX-Injected: true",
        body: Data(),
        userAgent: "UA"
      )
    }

    let okResp = try PinnedIPHTTPSPostTransport.parseHTTPResponse(
      Data("HTTP/1.1 202 Accepted\r\nContent-Length: 2\r\n\r\nok".utf8),
      maxResponseBytes: 1024
    )
    #expect(okResp.statusCode == 202)

    let redirectResp = try PinnedIPHTTPSPostTransport.parseHTTPResponse(
      Data("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/admin\r\n\r\n".utf8),
      maxResponseBytes: 1024
    )
    #expect(redirectResp.statusCode == 302)
    #expect(redirectResp.locationHeader == "http://127.0.0.1/admin")

    let oversized = Data("HTTP/1.1 200 OK\r\n\r\n".utf8) + Data(repeating: 0x41, count: 2_048)
    #expect(throws: MailCleanupError.responseTooLarge(1024)) {
      _ = try PinnedIPHTTPSPostTransport.parseHTTPResponse(oversized, maxResponseBytes: 1024)
    }

    let engine = try RustOhMyMacEngine(inMemory: true)
    let continuationBombTransport = ScriptedIMAPTransport {
      ScriptedIMAPSession { _ in
        [
          ScriptedIMAPFrame(line: "+ unexpected continuation 1"),
          ScriptedIMAPFrame(line: "+ unexpected continuation 2"),
        ]
      }
    }
    let client = MailIMAPClient(engine: engine, transport: continuationBombTransport)
    let config = MailServerConfig(
      preset: .iCloud,
      email: "safe@icloud.com",
      imapHost: "imap.mail.me.com",
      imapPort: 993,
      tlsRequired: true
    )
    var rejected = false
    do {
      try await client.verifyConnection(
        config: config,
        credential: MailCredentialRecord(
          accountID: "acct",
          authKind: .imapPassword,
          appPassword: "valid-app-password"
        )
      )
    } catch let err as MailCleanupError {
      if case .imapProtocolError = err { rejected = true }
    }
    #expect(rejected)
  }
}
