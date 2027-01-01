// 覆盖 MailIMAPClient 协议异常分支、LiveMailCleanupService 边界与 Gmail BYO OAuth 错误处理测试。

import Foundation
import Testing

@testable import OhMyMacCore

/// 面向邮箱协议测试的轻量通用错误类型。
private struct MailServiceSampleError: LocalizedError {
  let message: String

  var errorDescription: String? { message }
}

/// 面向邮箱 OAuth 测试的可控浏览器打开失败替身。
private final class FailingMailOAuthBrowser:
  CloudOAuthLoopbackListening,
  CloudOAuthExternalURLOpening,
  @unchecked Sendable
{
  /// 构造立即可关闭的最小模拟回环会话。
  func startSession(timeoutSeconds: TimeInterval) throws -> any CloudOAuthLoopbackSession {
    UnusedMailLoopbackSession()
  }

  /// 模拟系统默认浏览器打开失败。
  @MainActor
  func open(_ url: URL) -> Bool { false }
}

/// 配合浏览器打开失败用例使用的占位回环会话。
private final class UnusedMailLoopbackSession: CloudOAuthLoopbackSession, @unchecked Sendable {
  let redirectURI = "http://127.0.0.1:49200/oauth/callback"

  /// 不应被调用的回调等待方法。
  func waitForCallbackURL() async throws -> URL {
    throw MailCleanupError.imapAuthFailed("unused")
  }

  /// 空实现释放方法。
  func close() {}
}

/// 覆盖 MailIMAPClient 与 LiveMailCleanupService 异常及 Gmail OAuth 错误路径的测试套件。
@Suite("CoreCov: Mail IMAP Client & Service Error Paths")
struct CoreCovMailServiceAndClientTests {
  /// 验证 MailIMAPClient 缺失凭据、登录失败脱敏、缺失文件夹跳过与超大字面量拦截。
  @Test("MailIMAPClient blocks missing credentials, redacts login errors, and caps huge literals")
  func imapClientAuthAndFetchErrors() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let cfg = MailServerConfig(
      preset: .iCloud, email: "u@icloud.com", imapHost: "imap.mail.me.com",
      imapPort: 993, tlsRequired: true
    )
    let okClient = MailIMAPClient(
      engine: engine,
      transport: ScriptedIMAPTransport {
        ScriptedIMAPSession { cmd in
          let tag = String(cmd.split(separator: " ").first ?? "")
          return [ScriptedIMAPFrame(line: "\(tag) OK done")]
        }
      }
    )

    await #expect(throws: MailCleanupError.self) {
      try await okClient.verifyConnection(
        config: cfg,
        credential: MailCredentialRecord(accountID: "a", authKind: .imapPassword, appPassword: "")
      )
    }
    await #expect(throws: MailCleanupError.self) {
      try await okClient.verifyConnection(
        config: cfg,
        credential: MailCredentialRecord(
          accountID: "a", authKind: .gmailXOAuth2Byo, oauthAccessToken: nil
        )
      )
    }

    let validCred = MailCredentialRecord(
      accountID: "a", authKind: .imapPassword, appPassword: "SecretPassword77"
    )
    let authFailClient = MailIMAPClient(
      engine: engine,
      transport: ScriptedIMAPTransport {
        ScriptedIMAPSession { cmd in
          let tag = String(cmd.split(separator: " ").first ?? "")
          if cmd.contains(" LOGIN ") {
            return [ScriptedIMAPFrame(line: "\(tag) NO invalid SecretPassword77")]
          }
          return [ScriptedIMAPFrame(line: "\(tag) OK done")]
        }
      }
    )
    do {
      try await authFailClient.verifyConnection(config: cfg, credential: validCred)
      Issue.record("Expected auth failure")
    } catch let err as MailCleanupError {
      #expect(!err.description.contains("SecretPassword77"))
    }

    let badFetchClient = MailIMAPClient(
      engine: engine,
      transport: ScriptedIMAPTransport {
        ScriptedIMAPSession { cmd in
          let tag = String(cmd.split(separator: " ").first ?? "")
          if cmd.contains(" EXAMINE \"MissingBox\"") {
            return [ScriptedIMAPFrame(line: "\(tag) NO missing")]
          }
          if cmd.contains(" UID SEARCH UNDELETED") {
            return [
              ScriptedIMAPFrame(line: "* SEARCH 10"),
              ScriptedIMAPFrame(line: "\(tag) OK SEARCH"),
            ]
          }
          if cmd.contains(" UID FETCH ") {
            return [
              ScriptedIMAPFrame(line: "* 1 FETCH (UID 10 BODY[HEADER.FIELDS (FROM)] {3000000}"),
              ScriptedIMAPFrame(line: "\(tag) OK FETCH"),
            ]
          }
          return [ScriptedIMAPFrame(line: "\(tag) OK done")]
        }
      }
    )
    await #expect(throws: MailCleanupError.self) {
      _ = try await badFetchClient.fetchHeaderEnvelopes(
        config: cfg, credential: validCred,
        mailboxBudgets: [("MissingBox", 5), ("INBOX", 5)], totalLimit: 5
      )
    }
  }

  /// 验证 MailIMAPClient 在 SELECT、UID MOVE 与回退 UID COPY 被服务端拒绝时的错误传播。
  @Test("MailIMAPClient rejects failed SELECT, UID MOVE, and fallback UID COPY commands")
  func imapClientMoveAndSelectErrors() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let cfg = MailServerConfig(
      preset: .iCloud, email: "u@icloud.com", imapHost: "imap.mail.me.com",
      imapPort: 993, tlsRequired: true
    )
    let cred = MailCredentialRecord(accountID: "a", authKind: .imapPassword, appPassword: "pw")

    let moveRejectClient = MailIMAPClient(
      engine: engine,
      transport: ScriptedIMAPTransport {
        ScriptedIMAPSession { cmd in
          let tag = String(cmd.split(separator: " ").first ?? "")
          if cmd.contains(" CAPABILITY") {
            return [
              ScriptedIMAPFrame(line: "* CAPABILITY IMAP4rev1 MOVE"),
              ScriptedIMAPFrame(line: "\(tag) OK"),
            ]
          }
          if cmd.contains(" UID MOVE ") {
            return [ScriptedIMAPFrame(line: "\(tag) NO move denied")]
          }
          return [ScriptedIMAPFrame(line: "\(tag) OK")]
        }
      }
    )
    await #expect(throws: MailCleanupError.self) {
      try await moveRejectClient.moveMessages(
        config: cfg, credential: cred, sourceMailbox: "INBOX", uids: [1],
        destinationMailbox: "Archive"
      )
    }

    let copyRejectClient = MailIMAPClient(
      engine: engine,
      transport: ScriptedIMAPTransport {
        ScriptedIMAPSession { cmd in
          let tag = String(cmd.split(separator: " ").first ?? "")
          if cmd.contains(" CAPABILITY") {
            return [
              ScriptedIMAPFrame(line: "* CAPABILITY IMAP4rev1"),
              ScriptedIMAPFrame(line: "\(tag) OK"),
            ]
          }
          if cmd.contains(" UID COPY ") {
            return [ScriptedIMAPFrame(line: "\(tag) NO copy denied")]
          }
          return [ScriptedIMAPFrame(line: "\(tag) OK")]
        }
      }
    )
    await #expect(throws: MailCleanupError.self) {
      try await copyRejectClient.moveMessages(
        config: cfg, credential: cred, sourceMailbox: "INBOX", uids: [1],
        destinationMailbox: "Archive"
      )
    }

    let selectRejectClient = MailIMAPClient(
      engine: engine,
      transport: ScriptedIMAPTransport {
        ScriptedIMAPSession { cmd in
          let tag = String(cmd.split(separator: " ").first ?? "")
          if cmd.contains(" SELECT ") {
            return [ScriptedIMAPFrame(line: "\(tag) NO select denied")]
          }
          return [ScriptedIMAPFrame(line: "\(tag) OK")]
        }
      }
    )
    await #expect(throws: MailCleanupError.self) {
      try await selectRejectClient.moveMessages(
        config: cfg, credential: cred, sourceMailbox: "INBOX", uids: [1],
        destinationMailbox: "Archive"
      )
    }
  }

  /// 验证 LiveMailCleanupService 账号缺失、无效配置、部分失败归档与一键退订计数更新。
  @Test(
    "LiveMailCleanupService covers missing account, invalid config, partial archive, and unsubscribe"
  )
  func liveMailServiceAccountAndActionErrors() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let suite = "dev.ohmymac.tests.cov.mail.svc1.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suite))
    defer { defaults.removePersistentDomain(forName: suite) }

    let imapTransport = ScriptedIMAPTransport {
      ScriptedIMAPSession { cmd in
        let tag = String(cmd.split(separator: " ").first ?? "")
        if cmd.contains(" CAPABILITY") {
          return [
            ScriptedIMAPFrame(line: "* CAPABILITY IMAP4rev1 MOVE"),
            ScriptedIMAPFrame(line: "\(tag) OK"),
          ]
        }
        if cmd.contains(" SELECT \"BadBox\"") {
          return [ScriptedIMAPFrame(line: "\(tag) NO cannot open BadBox")]
        }
        return [ScriptedIMAPFrame(line: "\(tag) OK")]
      }
    }
    let service = LiveMailCleanupService(
      engine: engine,
      profileStore: MailAccountProfileStore(userDefaults: defaults),
      credentialStore: InMemoryMailCredentialStore(),
      imapClient: MailIMAPClient(engine: engine, transport: imapTransport),
      unsubscribeClient: MailUnsubscribeClient(
        engine: engine,
        dnsResolver: StubMailDNSResolver(ips: ["93.184.216.34"]),
        pinnedPostSender: { _ in 202 }
      ),
      nowProvider: { 1_766_550_000 }
    )

    #expect(service.presets().count == MailProviderPresetKind.allCases.count)
    await #expect(throws: MailCleanupError.self) {
      _ = try await service.scanAccount(accountID: "missing-acct", config: MailScanConfig())
    }
    await #expect(throws: MailCleanupError.self) {
      _ = try await service.addAccount(
        config: MailServerConfig(
          preset: .iCloud, email: "a@icloud.com", imapHost: "imap.mail.me.com", tlsRequired: false
        ),
        appPassword: "pw", oauthClientID: nil
      )
    }
    await #expect(throws: MailCleanupError.self) {
      _ = try await service.addAccount(
        config: MailServerConfig(
          preset: .iCloud, email: "a@icloud.com", imapHost: "imap.mail.me.com"),
        appPassword: "   ", oauthClientID: nil
      )
    }

    let snap = try await service.addAccount(
      config: MailServerConfig(
        preset: .iCloud, email: "u@icloud.com", imapHost: "imap.mail.me.com"),
      appPassword: "valid-password", oauthClientID: nil
    )
    let okMsg = MailClassifiedMessage(
      id: "m-ok", uid: 1, mailbox: "INBOX", senderEmail: "promo@example.com", senderName: "Promo",
      subject: "s", receivedEpochSecs: 100, ageDays: 40, sizeBytes: 200, attachmentBytes: 0,
      category: .oldPromotions, reason: "r", isSeen: true
    )
    let badMsg = MailClassifiedMessage(
      id: "m-bad", uid: 2, mailbox: "BadBox", senderEmail: "promo@example.com", senderName: "Promo",
      subject: "s", receivedEpochSecs: 100, ageDays: 40, sizeBytes: 200, attachmentBytes: 0,
      category: .oldPromotions, reason: "r", isSeen: true
    )
    let partial = try await service.executeCleanupAction(
      accountID: snap.id, messages: [okMsg, badMsg], action: .archive
    )
    #expect(partial.succeededCount == 1 && partial.failedCount == 1)

    let target = MailUnsubscribeTarget(
      httpsURL: "https://unsub.example.com/one",
      oneClickPostBody: "List-Unsubscribe=One-Click",
      supportsRFC8058OneClick: true
    )
    let unsubResult = try await service.unsubscribeOneClick(
      accountID: snap.id, senderEmail: "Promo@Example.com", target: target
    )
    #expect(unsubResult.succeeded)
    #expect(service.unsubscribedSenders(for: snap.id).contains("promo@example.com"))
  }

  /// 验证 LiveMailCleanupService+GmailOAuth 的非法 Client ID、打开浏览器失败、令牌兑换/刷新异常与脱敏。
  @Test(
    "LiveMailCleanupService+GmailOAuth covers bad clientID, browser fail, exchange and refresh errors"
  )
  func liveMailServiceGmailOAuthErrors() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let suite = "dev.ohmymac.tests.cov.mail.svc2.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suite))
    defer { defaults.removePersistentDomain(forName: suite) }

    let credStore = InMemoryMailCredentialStore()
    let httpFail = StubMailOAuthHTTPTransport { req, _ in
      let body = String(decoding: req.httpBody ?? Data(), as: UTF8.self)
      if body.contains("code=transport_err") {
        throw MailServiceSampleError(message: "socket boom code=transport_err")
      }
      return (400, Data("{\"error\":\"invalid_grant\"}".utf8))
    }
    let service = LiveMailCleanupService(
      engine: engine,
      profileStore: MailAccountProfileStore(userDefaults: defaults),
      credentialStore: credStore,
      imapClient: MailIMAPClient(
        engine: engine,
        transport: ScriptedIMAPTransport {
          ScriptedIMAPSession { cmd in
            let tag = String(cmd.split(separator: " ").first ?? "")
            return [ScriptedIMAPFrame(line: "\(tag) OK")]
          }
        }
      ),
      httpTransport: httpFail,
      loopbackListener: FailingMailOAuthBrowser(),
      externalURLOpener: FailingMailOAuthBrowser(),
      nowProvider: { 1_766_550_000 }
    )

    await #expect(throws: MailCleanupError.self) {
      _ = try await service.addAccount(
        config: MailServerConfig(
          preset: .gmailOAuthByo, email: "a@gmail.com", imapHost: "imap.gmail.com"),
        appPassword: nil, oauthClientID: "bad"
      )
    }
    await #expect(throws: MailCleanupError.self) {
      _ = try await service.addAccount(
        config: MailServerConfig(
          preset: .gmailOAuthByo, email: "a@gmail.com", imapHost: "imap.gmail.com"),
        appPassword: nil, oauthClientID: "1234567890-abcdef123456.apps.googleusercontent.com"
      )
    }

    let snap = try await service.addAccount(
      config: MailServerConfig(
        preset: .iCloud, email: "u@icloud.com", imapHost: "imap.mail.me.com"),
      appPassword: "valid-password", oauthClientID: nil
    )

    await #expect(throws: MailCleanupError.self) {
      _ = try await service.exchangeGoogleCode(
        accountID: snap.id, clientID: "1234567890-abcdef123456.apps.googleusercontent.com",
        code: "bad_code", verifier: "verifier_secret_value_1234567890",
        redirectURI: "http://127.0.0.1:49200/oauth/callback"
      )
    }
    do {
      _ = try await service.exchangeGoogleCode(
        accountID: snap.id, clientID: "1234567890-abcdef123456.apps.googleusercontent.com",
        code: "transport_err", verifier: "verifier_secret_value_1234567890",
        redirectURI: "http://127.0.0.1:49200/oauth/callback"
      )
      Issue.record("Expected transport error")
    } catch let err as MailCleanupError {
      #expect(!err.description.contains("transport_err"))
    }

    try credStore.save(
      MailCredentialRecord(
        accountID: snap.id, authKind: .gmailXOAuth2Byo, oauthAccessToken: "ya29.exp",
        oauthRefreshToken: "1//0g_ref", oauthExpiresAtEpochSecs: 100,
        oauthClientID: "1234567890-abcdef123456.apps.googleusercontent.com"
      ),
      forAccountID: snap.id
    )
    await #expect(throws: MailCleanupError.self) {
      _ = try await service.resolveValidCredential(for: snap.profile)
    }

    try credStore.delete(forAccountID: snap.id)
    await #expect(throws: MailCleanupError.self) {
      _ = try await service.resolveValidCredential(for: snap.profile)
    }
  }
}
