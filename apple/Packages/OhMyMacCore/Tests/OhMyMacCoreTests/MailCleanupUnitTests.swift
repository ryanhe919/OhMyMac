// 验证邮箱清理 Rust FFI 往返、模型报告不可变投影及 MockMailCleanupService 生命周期行为。

import Foundation
import Testing

@testable import OhMyMacCore

/// 覆盖邮箱清理领域模型、Rust FFI 集成往返及模拟服务生命周期单元测试。
@Suite("Unit: Email Cleanup Core Models, Rust FFI & Service")
struct MailCleanupUnitTests {
  /// 验证真实 RustOhMyMacEngine 通过 UniFFI 提供全部 7 组 IMAPS 预设与本地分类分析往返。
  @Test("RustOhMyMacEngine mail presets, validation, header parsing, and classification roundtrip")
  func rustEngineMailFFIRoundtrip() async throws {
    let engine = try RustOhMyMacEngine(inMemory: true)
    let presets = engine.listMailProviderPresets()
    #expect(presets.count == 7)
    #expect(presets.allSatisfy { $0.tlsRequired && $0.imapPort == 993 })

    let validated = try engine.validateMailServerConfig(
      MailServerConfig(
        preset: .gmailAppPassword,
        email: "dev@gmail.com",
        imapHost: "",
        imapPort: 993,
        tlsRequired: true
      )
    )
    #expect(validated.imapHost == "imap.gmail.com")
    #expect(validated.trashMailbox == "[Gmail]/Trash")

    let rawJSON = """
      [
        {
          "uid": 51,
          "mailbox": "INBOX",
          "flags": [],
          "size_bytes": 150000,
          "raw_headers": "From: \\"Deals\\" <promo@shop.example.com>\\r\\nSubject: =?UTF-8?B?6ZmQ5pe25L+D6ZSA?=\\r\\nDate: Mon, 01 Sep 2025 10:00:00 +0000\\r\\nList-Unsubscribe: <https://unsub.shop.example.com/u/51>\\r\\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\\r\\n"
        }
      ]
      """
    let envelopes = try engine.parseMailHeadersJSON(rawJSON)
    #expect(envelopes.count == 1)
    #expect(envelopes[0].subject == "限时促销")

    let report = try await engine.analyzeMailEnvelopes(
      accountID: "acct_rust",
      accountEmail: "dev@gmail.com",
      provider: .gmailAppPassword,
      envelopes: envelopes,
      config: MailScanConfig(nowEpochSecs: 1_766_550_000)
    )
    #expect(report.totalScannedMessages == 1)
    #expect(report.senderGroups.count == 1)
    #expect(report.senderGroups[0].primaryCategory == .oldPromotions)
    #expect(report.unsubscribableSenderCount == 1)

    #expect(try engine.buildIMAPQuotedString("a\"b\\c") == "\"a\\\"b\\\\c\"")
    var crlfRejected = false
    do {
      _ = try engine.buildIMAPQuotedString("bad\r\nLOGOUT")
    } catch {
      crlfRejected = true
    }
    #expect(crlfRejected)
  }

  /// 验证 MockMailCleanupService 完整支持账号添加、归档/移入废纸篓投影与 RFC 8058 一键退订。
  @Test("MockMailCleanupService add, scan, reversible cleanup projection, and unsubscribe flow")
  func mockMailServiceEndToEndLifecycle() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let service = MockMailCleanupService(engine: engine, initiallyPopulated: true)

    let initialAccounts = await service.accountSnapshots()
    #expect(initialAccounts.count == 3)

    let iCloudID = try #require(
      initialAccounts.first(where: { $0.profile.provider == .iCloud })?.id)
    let reportBefore = try await service.scanAccount(accountID: iCloudID, config: MailScanConfig())
    let promoGroup = try #require(
      reportBefore.senderGroups.first(where: { $0.primaryCategory == .oldPromotions })
    )
    let target = try #require(promoGroup.unsubscribeTarget)
    let unsubResult = try await service.unsubscribeOneClick(
      accountID: iCloudID,
      senderEmail: promoGroup.senderEmail,
      target: target
    )
    #expect(unsubResult.succeeded)
    #expect(
      service.unsubscribedSenders(for: iCloudID).contains(promoGroup.senderEmail.lowercased()))

    let archiveResult = try await service.executeCleanupAction(
      accountID: iCloudID,
      messages: promoGroup.messages,
      action: .archive
    )
    #expect(archiveResult.succeededCount == UInt32(promoGroup.messages.count))
    let reportAfter = try #require(service.cachedReport(for: iCloudID))
    #expect(!reportAfter.senderGroups.contains { $0.senderEmail == promoGroup.senderEmail })

    let added = try await service.addAccount(
      config: MailServerConfig(
        preset: .outlook,
        email: "team@outlook.com",
        imapHost: "outlook.office365.com",
        imapPort: 993,
        tlsRequired: true
      ),
      appPassword: "outlook-test-app-password",
      oauthClientID: nil
    )
    #expect(added.profile.provider == .outlook)
    #expect(await service.accountSnapshots().count == 4)

    try await service.disconnectAndWipeAccount(accountID: added.id)
    #expect(await service.accountSnapshots().count == 3)
  }
}
