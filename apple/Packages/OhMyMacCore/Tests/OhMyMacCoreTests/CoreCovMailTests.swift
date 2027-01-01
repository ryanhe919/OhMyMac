// 覆盖 EngineProtocol+Mail 默认扩展、邮箱领域模型投影、FETCH 解析器与 Keychain 错误路径测试。

import Foundation
import Security
import Testing

@testable import OhMyMacCore

/// 仅实现核心引擎必需方法的最小桩类型，用于直接验证 EngineProtocol+Mail 默认协议实现。
private final class MailDefaultsStubEngine: OhMyMacEngineProtocol, Sendable {
  /// 返回占位健康状态。
  func health() -> CoreHealthInfo {
    CoreHealthInfo(
      engineVersion: "0.1.0",
      rustTarget: "aarch64",
      hostArch: "arm64",
      registeredProviders: [],
      uptimeMs: 0
    )
  }

  /// 返回空缓存软件清单。
  func cachedSoftware() -> [SoftwareItem] { [] }

  /// 返回空扫描软件清单。
  func scanSoftware(
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> [SoftwareItem] { [] }

  /// 默认放行测试路径校验。
  func validateRemovablePath(_ path: String) throws -> Bool { true }

  /// 返回空应用空间分析结果。
  func inspectAppStorage(appID: String) async throws -> AppStorageBreakdown {
    AppStorageBreakdown(
      appID: appID,
      binaryBytes: 0,
      cacheBytes: 0,
      userDataBytes: 0,
      otherBytes: 0,
      artifacts: []
    )
  }

  /// 返回空全局空间报告。
  func scanGlobalSpace() async throws -> GlobalSpaceReport {
    GlobalSpaceReport(
      totalCacheBytes: 0,
      totalOrphanBytes: 0,
      totalQuickCleanBytes: 0,
      appCacheSummaries: [],
      orphanGroups: [],
      quickCleanItems: []
    )
  }

  /// 返回空 Homebrew 过期列表。
  func checkBrewOutdated(greedy: Bool) async throws -> [BrewOutdatedEntry] { [] }

  /// 返回默认升级成功。
  func runBrewUpgrade(
    operationID: String,
    tokens: [String],
    isCask: Bool,
    onLog: (@Sendable (OperationLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> Bool { true }

  /// 返回默认未取消状态。
  func cancelOperation(operationID: String) -> Bool { false }
}

/// 面向 Keychain 错误分支验证的可编程邮箱 Keychain 替身。
private final class FaultyMailKeychainSpy: @unchecked Sendable {
  var updateStatuses: [OSStatus] = []
  var addStatus: OSStatus = errSecSuccess
  var copyStatus: OSStatus = errSecItemNotFound
  var deleteStatus: OSStatus = errSecSuccess
  private var updateIndex = 0

  /// 构造绑定当前预设返回码的 MailKeychainOperations 操作集。
  func makeOperations() -> MailKeychainOperations {
    MailKeychainOperations(
      add: { [self] _ in addStatus },
      copyMatching: { [self] _, _ in copyStatus },
      update: { [self] _, _ in
        let status =
          updateIndex < updateStatuses.count ? updateStatuses[updateIndex] : errSecItemNotFound
        updateIndex += 1
        return status
      },
      delete: { [self] _ in deleteStatus }
    )
  }
}

/// 覆盖 EngineProtocol+Mail、邮箱模型投影、FETCH 解析与 Keychain 故障边界的测试套件。
@Suite("CoreCov: Mail Defaults, Models, Parser & Keychain")
struct CoreCovMailTests {
  /// 验证 EngineProtocol+Mail 全部预设、服务器配置校验、引号编码、UID 校验与命令构造默认实现。
  @Test("EngineProtocol+Mail validates configs, mailboxes, UIDs, quoted strings, and commands")
  func engineProtocolMailConfigAndCommands() async throws {
    let engine = MailDefaultsStubEngine()
    let presets = engine.listMailProviderPresets()
    #expect(presets.count == MailProviderPresetKind.allCases.count)
    #expect(presets.allSatisfy { $0.imapPort == 993 && $0.tlsRequired })

    let validCfg = try engine.validateMailServerConfig(
      MailServerConfig(
        preset: .iCloud,
        email: " alice@icloud.com ",
        imapHost: "",
        imapPort: 993,
        tlsRequired: true,
        archiveMailbox: "",
        trashMailbox: ""
      )
    )
    #expect(validCfg.email == "alice@icloud.com")
    #expect(validCfg.imapHost == "imap.mail.me.com")
    #expect(validCfg.archiveMailbox == "Archive")
    #expect(validCfg.trashMailbox == "Deleted Messages")

    let invalidConfigs: [MailServerConfig] = [
      MailServerConfig(
        preset: .iCloud, email: "a@b.com", imapHost: "imap.mail.me.com", tlsRequired: false),
      MailServerConfig(
        preset: .iCloud, email: "a@b.com", imapHost: "imap.mail.me.com", imapPort: 143),
      MailServerConfig(
        preset: .iCloud, email: "a@b.com", imapHost: "imap.mail.me.com", imapPort: 0),
      MailServerConfig(preset: .iCloud, email: "not-an-email", imapHost: "imap.mail.me.com"),
      MailServerConfig(preset: .iCloud, email: "a\"b@c.com", imapHost: "imap.mail.me.com"),
      MailServerConfig(preset: .customImap, email: "a@b.com", imapHost: "localhost"),
      MailServerConfig(preset: .customImap, email: "a@b.com", imapHost: "mail.local"),
      MailServerConfig(preset: .customImap, email: "a@b.com", imapHost: "1.2.3.4"),
      MailServerConfig(preset: .customImap, email: "a@b.com", imapHost: "0x7f.0x00.0x00.0x01"),
      MailServerConfig(preset: .customImap, email: "a@b.com", imapHost: "mail.example.123"),
      MailServerConfig(preset: .customImap, email: "a@b.com", imapHost: "bad..example.com"),
    ]
    for bad in invalidConfigs {
      #expect(throws: OhMyMacEngineError.self) { _ = try engine.validateMailServerConfig(bad) }
    }

    #expect(try engine.validateIMAPMailboxName("  [Gmail]/All Mail ") == "[Gmail]/All Mail")
    for badBox in [
      "", "bad\"name", "bad\\name", "line\r\ninject", String(repeating: "a", count: 257),
    ] {
      #expect(throws: OhMyMacEngineError.self) { _ = try engine.validateIMAPMailboxName(badBox) }
    }

    #expect(try engine.validateIMAPUIDs([9, 2, 9, 5]) == "2,5,9")
    #expect(throws: OhMyMacEngineError.self) { _ = try engine.validateIMAPUIDs([]) }
    #expect(throws: OhMyMacEngineError.self) { _ = try engine.validateIMAPUIDs([1, 0]) }

    #expect(try engine.buildIMAPQuotedString(#"a"b\c"#) == #""a\"b\\c""#)
    #expect(throws: OhMyMacEngineError.self) { _ = try engine.buildIMAPQuotedString("bad\nline") }
    #expect(throws: OhMyMacEngineError.self) { _ = try engine.buildIMAPQuotedString("中文") }

    let fetchCmd = try engine.buildIMAPHeaderFetchCommand(tag: "F1", uidSet: "2,5")
    #expect(fetchCmd.contains("F1 UID FETCH 2,5") && fetchCmd.contains("BODY.PEEK[HEADER.FIELDS"))
    #expect(throws: OhMyMacEngineError.self) {
      _ = try engine.buildIMAPHeaderFetchCommand(tag: "", uidSet: "1")
    }
    #expect(
      try engine.buildIMAPMoveCommand(tag: "M1", uidSet: "2", targetMailbox: "Archive")
        == "M1 UID MOVE 2 \"Archive\"")

    let env = MailHeaderEnvelope(uid: 3, senderEmail: "a@example.com")
    let rawJSON = String(decoding: try JSONEncoder().encode([env]), as: UTF8.self)
    #expect(try engine.parseMailHeadersJSON(rawJSON).count == 1)
    #expect(try engine.parseMailHeadersJSON("invalid-json").isEmpty)
    let report = try await engine.analyzeMailEnvelopes(
      accountID: "acct-1", accountEmail: "u@example.com", provider: .iCloud,
      envelopes: [env], config: MailScanConfig()
    )
    #expect(report.totalScannedMessages == 1)
  }

  /// 验证 EngineProtocol+Mail 退订 URL、公网 IP 校验与凭据脱敏默认实现覆盖全部阻断网段。
  @Test("EngineProtocol+Mail SSRF guard blocks private/special IPs and bad unsubscribe URLs")
  func engineProtocolMailSSRFAndRedaction() throws {
    let engine = MailDefaultsStubEngine()
    #expect(
      try engine.validateMailUnsubscribeURL("https://unsub.example.com:443/u?id=1")
        == "https://unsub.example.com:443/u?id=1"
    )
    let badURLs = [
      "http://unsub.example.com/u",
      "https://unsub.example.com:8443/u",
      "https://unsub.example.com/u#frag",
      "https://user@unsub.example.com/u",
      "https://[::1]/u",
      "https://localhost/u",
      "https://host.home.arpa/u",
      "https://unsub.example.com/" + String(repeating: "a", count: 2_050),
    ]
    for bad in badURLs {
      #expect(throws: OhMyMacEngineError.self) { _ = try engine.validateMailUnsubscribeURL(bad) }
    }

    #expect(try engine.validateMailUnsubscribeResolvedIPs(["93.184.216.34", "2606:2800:220:1::1"]))
    #expect(try engine.validateMailUnsubscribeResolvedIPs(["3001:db9::1"]))

    let blockedIPs: [[String]] = [
      [], [""], ["0.0.0.1"], ["10.1.2.3"], ["127.0.0.1"], ["169.254.169.254"],
      ["172.20.1.1"], ["192.168.0.1"], ["100.64.0.1"], ["224.0.0.1"], ["1.2.3"],
      ["::1"], ["::"], ["::ffff:93.184.216.34"], ["fe80::1"], ["fc00::1"], ["fd12::1"],
      ["ff02::1"], ["2002:7f00:1::1"], ["2001:db8::1"], ["3fff::1"], ["64:ff9b::1"],
      ["100::1"], ["1000::1"],
    ]
    for ips in blockedIPs {
      #expect(throws: OhMyMacEngineError.self) {
        _ = try engine.validateMailUnsubscribeResolvedIPs(ips)
      }
    }

    let scrubbed = engine.redactMailSecrets(
      "A01 LOGIN user@example.com MySecretPass99", extraSecrets: ["ExtraSecretVal"]
    )
    #expect(!scrubbed.contains("MySecretPass99") && scrubbed.contains("[REDACTED]"))
  }

  /// 验证邮箱全部模型计算属性、饱和算术、错误枚举文案及报告移除投影排序规则。
  @Test("Mail models, error descriptions, saturating math, and report removal projection")
  func mailModelsProjectionAndErrors() {
    for preset in MailProviderPresetKind.allCases {
      #expect(!preset.id.isEmpty && !preset.displayName.isEmpty && !preset.systemImage.isEmpty)
      #expect(!preset.defaultArchiveMailbox.isEmpty && !preset.defaultTrashMailbox.isEmpty)
      #expect(!preset.localizedAppPasswordHelpHint.isEmpty)
      let model = MailServerPreset(
        preset: preset, displayName: preset.displayName, imapHost: preset.defaultIMAPHost,
        authKind: preset.authKind, defaultArchiveMailbox: preset.defaultArchiveMailbox,
        defaultTrashMailbox: preset.defaultTrashMailbox,
        appPasswordHelpHint: preset.localizedAppPasswordHelpHint
      )
      #expect(model.id == preset.rawValue)
    }
    #expect(!MailAuthKind.imapPassword.badgeTitle.isEmpty)
    #expect(!MailAuthKind.gmailXOAuth2Byo.badgeTitle.isEmpty)
    for cat in MailCategory.allCases {
      #expect(!cat.id.isEmpty && !cat.displayName.isEmpty && !cat.systemImage.isEmpty)
      #expect(
        MailCategorySummary(category: cat, messageCount: 1, totalBytes: 10).id == cat.rawValue)
    }
    #expect(MailMath.saturatingAdd(UInt64.max, 5) == UInt64.max)
    #expect(MailMath.saturatingAdd(UInt32.max, 5) == UInt32.max)

    let allErrors: [MailCleanupError] = [
      .invalidConfig("bad"), .missingCredential("missing"), .keychainFailure(-25_293),
      .accountNotFound("acct-9"), .imapConnectionFailed("dropped"), .imapAuthFailed("denied"),
      .imapProtocolError("bad frame"), .unsubscribeNotOneClick,
      .unsubscribeSSRFBlocked("127.0.0.1"),
      .redirectBlocked("302"), .responseTooLarge(1_024), .unsubscribeHTTPFailed(503),
    ]
    for err in allErrors {
      #expect(!err.description.isEmpty && err.debugDescription.contains("MailCleanupError"))
    }

    let unsubA = MailUnsubscribeTarget(
      httpsURL: "https://a.example.com/u", supportsRFC8058OneClick: false)
    let m1 = MailClassifiedMessage(
      id: "m1", uid: 1, mailbox: "INBOX", senderEmail: "b@example.com", senderName: "B",
      subject: "s1", receivedEpochSecs: 100, ageDays: 40, sizeBytes: 500, attachmentBytes: 100,
      category: .oldPromotions, reason: "r", isSeen: true, unsubscribe: unsubA
    )
    let m2 = MailClassifiedMessage(
      id: "m2", uid: 2, mailbox: "INBOX", senderEmail: "b@example.com", senderName: "B",
      subject: "s2", receivedEpochSecs: 100, ageDays: 60, sizeBytes: 300, attachmentBytes: 0,
      category: .automatedEmails, reason: "r", isSeen: true
    )
    let m3 = MailClassifiedMessage(
      id: "m3", uid: 3, mailbox: "INBOX", senderEmail: "a@example.com", senderName: "A",
      subject: "s3", receivedEpochSecs: 100, ageDays: 20, sizeBytes: 300, attachmentBytes: 0,
      category: .forgottenEmails, reason: "r", isSeen: false
    )
    let groupB = MailSenderGroup(
      senderEmail: "b@example.com", senderName: "B", primaryCategory: .oldPromotions,
      messageCount: 2, totalBytes: 800, attachmentBytes: 100, oldestAgeDays: 60,
      supportsOneClickUnsubscribe: false, unsubscribeTarget: unsubA, messages: [m1, m2]
    )
    let groupA = MailSenderGroup(
      senderEmail: "a@example.com", senderName: "A", primaryCategory: .forgottenEmails,
      messageCount: 1, totalBytes: 300, attachmentBytes: 0, oldestAgeDays: 20,
      supportsOneClickUnsubscribe: false, unsubscribeTarget: nil, messages: [m3]
    )
    #expect(groupA.id == "a@example.com")
    let report = MailAnalysisReport(
      accountID: "acct", accountEmail: "u@example.com", provider: .iCloud,
      totalScannedMessages: 3, totalReclaimableBytes: 1_100, totalAttachmentBytes: 100,
      senderGroups: [groupB, groupA]
    )
    #expect(report.applyingRemovedMessageIDs([]) == report)
    let updated = report.applyingRemovedMessageIDs(["m1"])
    #expect(updated.senderGroups.map(\.senderEmail) == ["a@example.com", "b@example.com"])
    #expect(updated.senderGroups[1].primaryCategory == .automatedEmails)
    #expect(updated.totalReclaimableBytes == 600)
  }

  /// 验证 IMAPFetchResponseParser 覆盖边界字面量、头部起源偏移、引号转义与畸形输入。
  @Test(
    "IMAPFetchResponseParser handles edge literals, origin offsets, quotes, and malformed lines")
  func imapFetchParserEdgeCases() {
    #expect(IMAPFetchResponseParser.splitTrailingLiteral(in: "plain line") == nil)
    #expect(IMAPFetchResponseParser.splitTrailingLiteral(in: "bad {abc}") == nil)
    #expect(IMAPFetchResponseParser.splitTrailingLiteral(in: "empty {}") == nil)
    #expect(
      IMAPFetchResponseParser.splitTrailingLiteral(in: "BODY[HEADER.FIELDS (FROM)] {0}")?.byteCount
        == 0)

    #expect(!IMAPFetchResponseParser.isHeaderFieldsLiteralPrefix("   "))
    #expect(!IMAPFetchResponseParser.isHeaderFieldsLiteralPrefix("BODYSTRUCTURE (\"TEXT\")"))
    #expect(
      !IMAPFetchResponseParser.isHeaderFieldsLiteralPrefix("BODY[HEADER.FIELDS (FROM) \"quoted\"]"))
    #expect(!IMAPFetchResponseParser.isHeaderFieldsLiteralPrefix("BODY[HEADER.FIELDS (FROM)"))
    #expect(IMAPFetchResponseParser.isHeaderFieldsLiteralPrefix("BODY[HEADER.FIELDS (FROM)]<0>"))
    #expect(!IMAPFetchResponseParser.isHeaderFieldsLiteralPrefix("BODY[HEADER.FIELDS (FROM)]<abc>"))
    #expect(!IMAPFetchResponseParser.isHeaderFieldsLiteralPrefix("BODY[HEADER.FIELDS (FROM)]tail"))

    #expect(IMAPFetchResponseParser.extractTopLevelAttributes(from: "* 1 OK nothing").isEmpty)
    #expect(IMAPFetchResponseParser.extractTopLevelAttributes(from: "* 1 FETCH no-paren").isEmpty)
    #expect(
      IMAPFetchResponseParser.buildFetchJSONItem(
        metaLine: "* 1 FETCH (UID 0 FLAGS ())", rawHeaders: "", mailbox: "INBOX"
      ) == nil
    )

    let complexLine =
      "* 2 FETCH (UID 42 FLAGS (\\Seen) BODYSTRUCTURE ((\"TEXT\" \"PLAIN\" (\"NAME\" \"a\\\"b\\\\c\" {notnum}) {3}\r\nabc)) RFC822.SIZE 1024)"
    let dto = IMAPFetchResponseParser.buildFetchJSONItem(
      metaLine: complexLine, rawHeaders: "From: a@example.com\r\n\r\n", mailbox: "INBOX"
    )
    #expect(dto?["uid"] as? UInt32 == 42 && dto?["size_bytes"] as? UInt64 == 1_024)
    #expect(dto?["bodystructure"] != nil)
  }

  /// 验证 KeychainMailCredentialStore 各类 OSStatus 故障与 MailAccountProfileStore 损坏回退及覆盖逻辑。
  @Test(
    "KeychainMailCredentialStore propagates OSStatus errors and ProfileStore handles upsert/corrupt"
  )
  func keychainErrorsAndProfileStoreEdges() throws {
    let record = MailCredentialRecord(accountID: "a1", authKind: .imapPassword, appPassword: "pw")

    let updateFailSpy = FaultyMailKeychainSpy()
    updateFailSpy.updateStatuses = [errSecAuthFailed]
    let store1 = KeychainMailCredentialStore(
      serviceName: "dev.ohmymac.tests.cov.mail.kc1", operations: updateFailSpy.makeOperations()
    )
    #expect(throws: MailCleanupError.keychainFailure(errSecAuthFailed)) {
      try store1.save(record, forAccountID: "a1")
    }

    let addFailSpy = FaultyMailKeychainSpy()
    addFailSpy.updateStatuses = [errSecItemNotFound]
    addFailSpy.addStatus = errSecDiskFull
    let store2 = KeychainMailCredentialStore(
      serviceName: "dev.ohmymac.tests.cov.mail.kc2", operations: addFailSpy.makeOperations()
    )
    #expect(throws: MailCleanupError.keychainFailure(errSecDiskFull)) {
      try store2.save(record, forAccountID: "a1")
    }

    let retryFailSpy = FaultyMailKeychainSpy()
    retryFailSpy.updateStatuses = [errSecItemNotFound, errSecParam]
    retryFailSpy.addStatus = errSecDuplicateItem
    let store3 = KeychainMailCredentialStore(
      serviceName: "dev.ohmymac.tests.cov.mail.kc3", operations: retryFailSpy.makeOperations()
    )
    #expect(throws: MailCleanupError.keychainFailure(errSecParam)) {
      try store3.save(record, forAccountID: "a1")
    }

    let loadDeleteFailSpy = FaultyMailKeychainSpy()
    loadDeleteFailSpy.copyStatus = errSecInteractionNotAllowed
    loadDeleteFailSpy.deleteStatus = errSecAuthFailed
    let store4 = KeychainMailCredentialStore(
      serviceName: "dev.ohmymac.tests.cov.mail.kc4", operations: loadDeleteFailSpy.makeOperations()
    )
    #expect(throws: MailCleanupError.keychainFailure(errSecInteractionNotAllowed)) {
      _ = try store4.load(forAccountID: "a1")
    }
    #expect(throws: MailCleanupError.keychainFailure(errSecAuthFailed)) {
      try store4.delete(forAccountID: "a1")
    }

    let suite = "dev.ohmymac.tests.cov.mail.prof.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suite))
    defer { defaults.removePersistentDomain(forName: suite) }
    defaults.set(Data("corrupt-json".utf8), forKey: MailAccountProfileStore.defaultStorageKey)
    let profileStore = MailAccountProfileStore(userDefaults: defaults)
    #expect(profileStore.loadAll().isEmpty)

    let p1 = MailAccountProfile(
      id: "id1", email: "a@example.com", provider: .iCloud, imapHost: "imap.mail.me.com",
      authKind: .imapPassword, archiveMailbox: "Archive", trashMailbox: "Deleted Messages"
    )
    let p1Updated = MailAccountProfile(
      id: "id1", email: "a@example.com", provider: .iCloud, imapHost: "imap.mail.me.com",
      authKind: .imapPassword, archiveMailbox: "Archive2", trashMailbox: "Trash"
    )
    try profileStore.upsert(p1)
    try profileStore.upsert(p1Updated)
    #expect(
      profileStore.loadAll().count == 1 && profileStore.loadAll()[0].archiveMailbox == "Archive2")
  }
}
