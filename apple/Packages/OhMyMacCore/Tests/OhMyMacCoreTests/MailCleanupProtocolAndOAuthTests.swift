// 验证多字面量 IMAP FETCH、UTF-8 BODYSTRUCTURE、非 MOVE 回退失败、公平多箱扫描配额、自移动拦截与 Gmail BYO OAuth 2.0 完整流程。

import Foundation
import Testing

@testable import OhMyMacCore

/// 覆盖 IMAP 多字面量解析、非 MOVE 能力精确匹配与失败传播、多箱公平扫描配额与 Gmail BYO OAuth 2.0 全链路测试。
@Suite("Protocol & OAuth: Multi-Literal IMAP, Fair Budgets, Self-Move Guard & Gmail BYO OAuth")
struct MailCleanupProtocolAndOAuthTests {
  /// 验证多字面量 FETCH（BODYSTRUCTURE UTF-8 字面量 + 引号内伪造 UID 诱饵 + 邮件头 X-Auto-Response-Suppress）解析无脱同步。
  @Test(
    "Multi-literal FETCH parses UTF-8 BODYSTRUCTURE, ignores quoted decoy UID, and reads X-Auto-Response-Suppress"
  )
  func multiLiteralFetchUTF8AndDecoyAttributes() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let utf8Filename = Data("季度报告_2026.pdf".utf8)
    let headerBlock = Data(
      [
        "From: \"HR Desk\" <hr@corp.example.com>",
        "Subject: Out of Office Summary",
        "Date: Thu, 15 Jan 2026 12:00:00 CST",
        "Message-ID: <multi77@corp.example.com>",
        "X-Auto-Response-Suppress: All",
        "",
      ].joined(separator: "\r\n").utf8
    )

    let transport = ScriptedIMAPTransport {
      ScriptedIMAPSession { command in
        let tag = String(command.split(separator: " ").first ?? "")
        if command.contains(" UID SEARCH UNDELETED") {
          return [
            ScriptedIMAPFrame(line: "* SEARCH 77"),
            ScriptedIMAPFrame(line: "\(tag) OK SEARCH"),
          ]
        }
        if command.contains(" UID FETCH ") {
          let line1 =
            "* 1 FETCH (BODYSTRUCTURE ((\"APPLICATION\" \"PDF\" (\"NAME\" \"UID 999 FLAGS (\\\\Deleted).pdf\") NIL NIL \"BASE64\" 12000)(\"APPLICATION\" \"PDF\" (\"NAME\" {\(utf8Filename.count)}"
          let line2 =
            ") NIL NIL \"BASE64\" 880000) \"MIXED\") UID 77 FLAGS (\\Seen) RFC822.SIZE 910000 BODY[HEADER.FIELDS (FROM SUBJECT DATE MESSAGE-ID LIST-UNSUBSCRIBE LIST-UNSUBSCRIBE-POST AUTO-SUBMITTED PRECEDENCE X-AUTO-RESPONSE-SUPPRESS)] {\(headerBlock.count)}"
          return [
            ScriptedIMAPFrame(lines: [line1, line2, ")"], literals: [utf8Filename, headerBlock]),
            ScriptedIMAPFrame(line: "\(tag) OK FETCH"),
          ]
        }
        return [ScriptedIMAPFrame(line: "\(tag) OK done")]
      }
    }

    let client = MailIMAPClient(engine: engine, transport: transport)
    let envelopes = try await client.fetchHeaderEnvelopes(
      config: MailServerConfig(
        preset: .iCloud,
        email: "alice@icloud.com",
        imapHost: "imap.mail.me.com",
        imapPort: 993,
        tlsRequired: true
      ),
      credential: MailCredentialRecord(
        accountID: "acct",
        authKind: .imapPassword,
        appPassword: "valid-app-password"
      ),
      mailboxes: ["INBOX"],
      maxMessages: 20
    )

    #expect(envelopes.count == 1)
    #expect(envelopes[0].uid == 77)
    #expect(envelopes[0].xAutoResponseSuppress == "All")
    #expect(envelopes[0].attachments.contains { $0.filename == "季度报告_2026.pdf" })

    let report = try await engine.analyzeMailEnvelopes(
      accountID: "acct",
      accountEmail: "alice@icloud.com",
      provider: .iCloud,
      envelopes: envelopes,
      config: MailScanConfig(nowEpochSecs: 1_768_500_000)
    )
    #expect(report.senderGroups.first?.primaryCategory == .automatedEmails)
  }

  /// 验证仅把精确独立词元 `MOVE` 视为支持 `UID MOVE`，且回退 `UID STORE \Deleted` 失败时必须向上抛错。
  @Test(
    "Non-MOVE exact capability matching rejects substring XMOVE and throws when UID STORE fails")
  func nonMoveExactCapabilityAndStoreFailurePropagation() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let transport = ScriptedIMAPTransport {
      ScriptedIMAPSession { command in
        let tag = String(command.split(separator: " ").first ?? "")
        if command.contains(" CAPABILITY") {
          return [
            ScriptedIMAPFrame(line: "* CAPABILITY IMAP4rev1 XMOVE UNMOVE"),
            ScriptedIMAPFrame(line: "\(tag) OK CAPABILITY"),
          ]
        }
        if command.contains(" UID STORE ") {
          return [ScriptedIMAPFrame(line: "\(tag) NO [CANNOT] readonly store denied")]
        }
        return [ScriptedIMAPFrame(line: "\(tag) OK done")]
      }
    }
    let client = MailIMAPClient(engine: engine, transport: transport)
    let config = MailServerConfig(
      preset: .iCloud,
      email: "alice@icloud.com",
      imapHost: "imap.mail.me.com",
      imapPort: 993,
      tlsRequired: true
    )
    let cred = MailCredentialRecord(
      accountID: "acct",
      authKind: .imapPassword,
      appPassword: "valid-app-password"
    )

    var storeThrew = false
    do {
      try await client.moveMessages(
        config: config,
        credential: cred,
        sourceMailbox: "INBOX",
        uids: [12],
        destinationMailbox: "Archive"
      )
    } catch let err as MailCleanupError {
      if case .imapProtocolError = err { storeThrew = true }
    }
    #expect(storeThrew)
    let cmds = transport.allSentCommands()
    #expect(!cmds.contains { $0.contains("UID MOVE") })
    #expect(cmds.contains { $0.contains("UID COPY 12 \"Archive\"") })
    #expect(cmds.contains { $0.contains("UID STORE 12 +FLAGS.SILENT (\\Deleted)") })

    var selfMoveBlocked = false
    do {
      try await client.moveMessages(
        config: config,
        credential: cred,
        sourceMailbox: "Deleted Messages",
        uids: [12],
        destinationMailbox: "deleted messages"
      )
    } catch let err as MailCleanupError {
      if case .imapProtocolError = err { selfMoveBlocked = true }
    }
    #expect(selfMoveBlocked)
  }

  /// 验证多文件夹扫描在收件箱超限时仍保证 Drafts/Trash 公平配额、自定义 IMAPS 同邮箱按主机区分且禁止废纸篓自移动。
  @Test(
    "Fair multi-mailbox budget avoids Drafts/Trash starvation, blocks Trash self-move & separates custom hosts"
  )
  func fairMultiMailboxBudgetSelfMoveGuardAndCustomHostIDs() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let suiteName = "dev.ohmymac.tests.mail.budget.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suiteName))
    defer { defaults.removePersistentDomain(forName: suiteName) }

    let transport = Self.makeMultiMailboxTransport()
    let service = LiveMailCleanupService(
      engine: engine,
      profileStore: MailAccountProfileStore(userDefaults: defaults),
      credentialStore: InMemoryMailCredentialStore(),
      imapClient: MailIMAPClient(engine: engine, transport: transport),
      nowProvider: { 1_766_550_000 }
    )

    let snap = try await service.addAccount(
      config: MailServerConfig(
        preset: .iCloud,
        email: "fair@icloud.com",
        imapHost: "imap.mail.me.com",
        imapPort: 993,
        tlsRequired: true
      ),
      appPassword: "valid-app-password",
      oauthClientID: nil
    )
    let report = try await service.scanAccount(
      accountID: snap.id,
      config: MailScanConfig(maxMessages: 9, nowEpochSecs: 1_766_550_000)
    )
    let allMessages = report.senderGroups.flatMap(\.messages)
    #expect(allMessages.contains { $0.mailbox == "Drafts" })
    #expect(allMessages.contains { $0.mailbox == "Deleted Messages" && $0.isInTrash })
    #expect(allMessages.contains { $0.mailbox == "INBOX" })
    #expect(report.totalScannedMessages <= 9)

    let trashMsg = try #require(allMessages.first { $0.isInTrash })
    let cmdsBeforeSelfMove = transport.allSentCommands().count
    let selfMoveReport = try await service.executeCleanupAction(
      accountID: snap.id,
      messages: [trashMsg],
      action: .moveToTrash
    )
    #expect(selfMoveReport.succeededCount == 0)
    #expect(selfMoveReport.failedCount == 1)
    #expect(transport.allSentCommands().count == cmdsBeforeSelfMove)

    let customA = try await service.addAccount(
      config: MailServerConfig(
        preset: .customImap,
        email: "ops@example.com",
        imapHost: "mail-a.example.com",
        imapPort: 993,
        tlsRequired: true
      ),
      appPassword: "valid-app-password",
      oauthClientID: nil
    )
    let customB = try await service.addAccount(
      config: MailServerConfig(
        preset: .customImap,
        email: "ops@example.com",
        imapHost: "mail-b.example.com",
        imapPort: 993,
        tlsRequired: true
      ),
      appPassword: "valid-app-password",
      oauthClientID: nil
    )
    #expect(customA.id != customB.id)
  }

  /// 验证 Gmail BYO OAuth 2.0 授权、XOAUTH2（含裸 `+` 续行）、并发刷新合并、空 refresh_token 保护、过期钳位与吊销全链路。
  @Test(
    "Gmail BYO OAuth callback validation, XOAUTH2 wire flow, coalesced refresh, empty refresh guard & revoke"
  )
  func gmailBYOOAuthFullLifecycleAndSecurity() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let suiteName = "dev.ohmymac.tests.mail.oauth.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suiteName))
    defer { defaults.removePersistentDomain(forName: suiteName) }

    let nowBox = LockedInt64Box(1_766_550_000)
    let credStore = InMemoryMailCredentialStore()
    let imapTransport = ScriptedIMAPTransport {
      ScriptedIMAPSession { command in
        let tag = String(command.split(separator: " ").first ?? "")
        if command.contains(" AUTHENTICATE XOAUTH2 ") {
          return [
            ScriptedIMAPFrame(line: "+"),
            ScriptedIMAPFrame(line: "\(tag) OK XOAUTH2 authenticated"),
          ]
        }
        return [ScriptedIMAPFrame(line: "\(tag) OK done")]
      }
    }
    let httpStub = StubMailOAuthHTTPTransport { req, _ in
      let url = req.url?.absoluteString ?? ""
      if url.contains("/revoke") {
        return (200, Data("{}".utf8))
      }
      let body = String(decoding: req.httpBody ?? Data(), as: UTF8.self)
      if body.contains("grant_type=authorization_code") {
        let json = """
          {"access_token":"ya29.initial_token","refresh_token":"1//0g_sticky_refresh","expires_in":120}
          """
        return (200, Data(json.utf8))
      }
      let refreshJSON = """
        {"access_token":"ya29.refreshed_token","refresh_token":"","expires_in":9999999999999}
        """
      return (200, Data(refreshJSON.utf8))
    }
    let browserHarness = StubMailOAuthBrowserHarness { authURL in
      let state =
        URLComponents(url: authURL, resolvingAgainstBaseURL: false)?
        .queryItems?.first(where: { $0.name == "state" })?.value ?? ""
      return URL(
        string: "http://127.0.0.1:49152/oauth/callback?code=auth_code_99&state=\(state)"
      ) ?? authURL
    }
    let service = LiveMailCleanupService(
      engine: engine,
      profileStore: MailAccountProfileStore(userDefaults: defaults),
      credentialStore: credStore,
      imapClient: MailIMAPClient(engine: engine, transport: imapTransport),
      httpTransport: httpStub,
      loopbackListener: browserHarness,
      externalURLOpener: browserHarness,
      nowProvider: { nowBox.get() }
    )

    let snap = try await service.addAccount(
      config: MailServerConfig(
        preset: .gmailOAuthByo,
        email: "byo@gmail.com",
        imapHost: "imap.gmail.com",
        imapPort: 993,
        tlsRequired: true
      ),
      appPassword: nil,
      oauthClientID: "1234567890-abcdef123456.apps.googleusercontent.com"
    )
    #expect(imapTransport.allSentCommands().contains { $0.contains("AUTHENTICATE XOAUTH2 ") })

    nowBox.set(1_766_550_200)
    let profile = snap.profile
    let refreshedResults = try await withThrowingTaskGroup(of: MailCredentialRecord.self) { group in
      for _ in 0..<5 {
        group.addTask { try await service.resolveValidCredential(for: profile) }
      }
      var list: [MailCredentialRecord] = []
      for try await rec in group { list.append(rec) }
      return list
    }
    #expect(refreshedResults.count == 5)
    #expect(refreshedResults.allSatisfy { $0.oauthAccessToken == "ya29.refreshed_token" })
    #expect(refreshedResults.allSatisfy { $0.oauthRefreshToken == "1//0g_sticky_refresh" })
    #expect(refreshedResults[0].oauthExpiresAtEpochSecs == 1_766_550_200 + Int64(86_400 * 365))
    let refreshRequests = httpStub.recordedRequests().filter {
      $0.body.contains("grant_type=refresh_token")
    }
    #expect(refreshRequests.count == 1)

    try await service.disconnectAndWipeAccount(accountID: snap.id)
    #expect(httpStub.recordedRequests().contains { $0.url.contains("/revoke") })
    #expect(try credStore.load(forAccountID: snap.id) == nil)
  }

  /// 验证 Gmail BYO OAuth 回调解析器严格拒绝片段、重复 state/code、userinfo、错误路径与错误响应。
  @Test("Gmail BYO OAuth callback validator rejects fragment, duplicate params, userinfo & errors")
  func gmailBYOOAuthRejectsMalformedCallbacks() throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let service = LiveMailCleanupService(
      engine: engine,
      credentialStore: InMemoryMailCredentialStore()
    )
    let badCallbacks = [
      "http://127.0.0.1:49152/oauth/callback?code=a&state=s1#frag",
      "http://127.0.0.1:49152/oauth/callback?code=a&state=s1&state=s1",
      "http://127.0.0.1:49152/oauth/callback?code=a&code=b&state=s1",
      "http://user@127.0.0.1:49152/oauth/callback?code=a&state=s1",
      "http://127.0.0.1:49152/wrong?code=a&state=s1",
      "http://127.0.0.1:49152/oauth/callback?error=access_denied&state=s1",
    ]
    for raw in badCallbacks {
      let url = try #require(URL(string: raw))
      var failed = false
      do {
        _ = try service.extractValidatedGmailCallbackCode(
          from: url,
          expectedState: "s1",
          expectedRedirectURI: "http://127.0.0.1:49152/oauth/callback"
        )
      } catch let err as MailCleanupError {
        if case .imapAuthFailed = err { failed = true }
      }
      #expect(failed)
    }
  }

  /// 构造包含超量收件箱（30 封）与草稿箱/废纸篓各 2 封邮件的多文件夹可控 IMAP 传输层。
  private static func makeMultiMailboxTransport() -> ScriptedIMAPTransport {
    ScriptedIMAPTransport {
      let currentMailbox = LockedStringBox()
      return ScriptedIMAPSession { command in
        let tag = String(command.split(separator: " ").first ?? "")
        if command.contains(" EXAMINE ") || command.contains(" SELECT ") {
          currentMailbox.set(command)
          return [ScriptedIMAPFrame(line: "\(tag) OK opened")]
        }
        if command.contains(" UID SEARCH UNDELETED") {
          let box = currentMailbox.get()
          if box.contains("\"Drafts\"") {
            return [
              ScriptedIMAPFrame(line: "* SEARCH 201 202"),
              ScriptedIMAPFrame(line: "\(tag) OK SEARCH"),
            ]
          }
          if box.contains("\"Deleted Messages\"") {
            return [
              ScriptedIMAPFrame(line: "* SEARCH 301 302"),
              ScriptedIMAPFrame(line: "\(tag) OK SEARCH"),
            ]
          }
          let inboxUIDs = (1...30).map(String.init).joined(separator: " ")
          return [
            ScriptedIMAPFrame(line: "* SEARCH \(inboxUIDs)"),
            ScriptedIMAPFrame(line: "\(tag) OK SEARCH"),
          ]
        }
        if command.contains(" UID FETCH ") {
          let box = currentMailbox.get()
          let uids = Self.expandTestUIDSet(from: command)
          let frames: [ScriptedIMAPFrame] = uids.enumerated().map { idx, uid in
            let flags = box.contains("\"Drafts\"") ? "(\\Draft)" : "()"
            let hdr = Data(
              [
                "From: \"Sender \(uid)\" <sender\(uid)@shop.example.com>",
                "Subject: Flash Sale #\(uid)",
                "Date: Mon, 01 Sep 2025 10:00:00 +0000",
                "List-Unsubscribe: <https://unsub.shop.example.com/\(uid)>",
                "List-Unsubscribe-Post: List-Unsubscribe=One-Click",
                "",
              ].joined(separator: "\r\n").utf8
            )
            return ScriptedIMAPFrame(
              line:
                "* \(idx + 1) FETCH (UID \(uid) FLAGS \(flags) RFC822.SIZE 180000 BODY[HEADER.FIELDS (FROM SUBJECT DATE MESSAGE-ID LIST-UNSUBSCRIBE LIST-UNSUBSCRIBE-POST AUTO-SUBMITTED PRECEDENCE X-AUTO-RESPONSE-SUPPRESS)] {\(hdr.count)}",
              literal: hdr,
              trailing: ")"
            )
          }
          return frames + [ScriptedIMAPFrame(line: "\(tag) OK FETCH")]
        }
        return [ScriptedIMAPFrame(line: "\(tag) OK done")]
      }
    }
  }

  /// 从测试 `UID FETCH <uidSet>` 指令中展开正整数 UID 数组供假服务器回放。
  private static func expandTestUIDSet(from command: String) -> [UInt32] {
    let parts = command.split(separator: " ")
    guard parts.count >= 4 else { return [] }
    var out: [UInt32] = []
    for segment in parts[3].split(separator: ",") {
      if let colon = segment.firstIndex(of: ":") {
        let start = UInt32(segment[..<colon]) ?? 0
        let end = UInt32(segment[segment.index(after: colon)...]) ?? 0
        if start > 0 && end >= start {
          out.append(contentsOf: start...end)
        }
      } else if let single = UInt32(segment), single > 0 {
        out.append(single)
      }
    }
    return out
  }
}

/// 保护可变 Unix 秒级测试时钟的线程安全盒。
private final class LockedInt64Box: @unchecked Sendable {
  private let lock = NSLock()
  private var value: Int64

  /// 使用初始时间戳构造线程安全盒。
  init(_ value: Int64) { self.value = value }

  /// 读取当前模拟时间戳。
  func get() -> Int64 { lock.withLock { value } }

  /// 更新当前模拟时间戳。
  func set(_ next: Int64) { lock.withLock { value = next } }
}
