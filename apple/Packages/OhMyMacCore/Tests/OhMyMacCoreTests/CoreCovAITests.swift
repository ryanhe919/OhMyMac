// 覆盖 AIReviewLabels、AIReviewModels、AIProviderModels、Environment、Redactor、缩略图编码与 Keychain 测试。

import CoreGraphics
import Foundation
import ImageIO
import Security
import SwiftUI
import Testing
import UniformTypeIdentifiers

@testable import OhMyMacCore

/// 面向 AI Keychain 错误路径验证的可编程底层操作替身。
private final class FaultyAIKeychainSpy: @unchecked Sendable {
  var updateStatuses: [OSStatus] = []
  var addStatus: OSStatus = errSecSuccess
  var copyStatus: OSStatus = errSecItemNotFound
  var deleteStatus: OSStatus = errSecSuccess
  private var updateIndex = 0

  /// 构造绑定当前预设 OSStatus 的 AIKeychainOperations 操作集。
  func makeOperations() -> AIKeychainOperations {
    AIKeychainOperations(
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

/// 面向 AI Keychain CRUD 单元测试的线程安全内存字典容器。
private final class InMemoryAIKeychainBox: @unchecked Sendable {
  let lock = NSLock()
  var data: [String: Data] = [:]
}

/// 面向 AI 脱敏测试的轻量错误结构。
private struct AIRedactSampleError: LocalizedError {
  let detail: String

  var errorDescription: String? { detail }
}

/// 生成包含随机噪点像素的测试图片文件以验证缩略图编码与体积压缩路径。
private func writeSyntheticNoisePNG(to url: URL, width: Int, height: Int) throws {
  var pixels = [UInt8](repeating: 0, count: width * height * 4)
  var state: UInt64 = 0x9E37_79B9_7F4A_7C15
  for idx in stride(from: 0, to: pixels.count, by: 4) {
    state = state &* 6_364_136_223_846_793_005 &+ 1
    pixels[idx] = UInt8(truncatingIfNeeded: state >> 56)
    pixels[idx + 1] = UInt8(truncatingIfNeeded: state >> 48)
    pixels[idx + 2] = UInt8(truncatingIfNeeded: state >> 40)
    pixels[idx + 3] = 255
  }
  let created = pixels.withUnsafeMutableBytes { buf -> Bool in
    guard let base = buf.baseAddress,
      let ctx = CGContext(
        data: base,
        width: width,
        height: height,
        bitsPerComponent: 8,
        bytesPerRow: width * 4,
        space: CGColorSpaceCreateDeviceRGB(),
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
      ),
      let img = ctx.makeImage(),
      let dest = CGImageDestinationCreateWithURL(
        url as CFURL, UTType.png.identifier as CFString, 1, nil
      )
    else {
      return false
    }
    CGImageDestinationAddImage(dest, img, nil)
    return CGImageDestinationFinalize(dest)
  }
  if !created {
    throw AIReviewError.invalidResponse("Failed to generate noise PNG")
  }
}

/// 覆盖 AI 本地化标签、领域/提供商模型、环境值、脱敏器、缩略图编码与 Keychain 存储的测试套件。
@Suite("CoreCov: AI Labels, Models, Environment, Redactor, Thumbnail & Keychain")
struct CoreCovAITests {
  /// 验证 AIReviewLabels 全部静态按钮、状态、配置与提供商/语言模式本地化文案。
  @Test("AIReviewLabels exposes non-empty localized strings for all static labels and providers")
  func aiReviewLabelsStaticAndProviders() {
    let staticLabels = [
      AIReviewLabels.reviewButton, AIReviewLabels.reviewingButton, AIReviewLabels.reReviewButton,
      AIReviewLabels.selectSafeItemsButton, AIReviewLabels.configureAIButton,
      AIReviewLabels.quickSetupButton, AIReviewLabels.openModelSettingsButton,
      AIReviewLabels.testConnectionButton, AIReviewLabels.testingConnectionButton,
      AIReviewLabels.refreshModelsButton, AIReviewLabels.signInCodexButton,
      AIReviewLabels.importCodexCLIButton, AIReviewLabels.disconnectButton,
      AIReviewLabels.saveAPIKeyButton, AIReviewLabels.clearCredentialButton,
      AIReviewLabels.clearVerdictsButton, AIReviewLabels.hubTitle, AIReviewLabels.hubSubtitle,
      AIReviewLabels.statusReady, AIReviewLabels.statusUnconfigured, AIReviewLabels.statusExpired,
      AIReviewLabels.statusConnected, AIReviewLabels.privacyMetadataOnlyNotice,
      AIReviewLabels.privacyThumbnailOptInNotice, AIReviewLabels.safetyAdvisoryNotice,
      AIReviewLabels.unconfiguredBannerTitle, AIReviewLabels.unconfiguredBannerMessage,
      AIReviewLabels.batchSummaryTitle, AIReviewLabels.verdictDetailTitle,
      AIReviewLabels.confidenceTitle, AIReviewLabels.rationaleTitle,
      AIReviewLabels.suggestedActionTitle, AIReviewLabels.providerLabel, AIReviewLabels.modelLabel,
      AIReviewLabels.baseURLLabel, AIReviewLabels.apiKeyLabel, AIReviewLabels.languageModeLabel,
      AIReviewLabels.allowThumbnailsLabel, AIReviewLabels.recentSessionsTitle,
      AIReviewLabels.noRecentSessionsMessage,
    ]
    for label in staticLabels {
      #expect(!label.isEmpty)
    }

    for provider in AIProviderKind.allCases {
      #expect(!provider.id.isEmpty && !provider.displayName.isEmpty && !provider.subtitle.isEmpty)
      #expect(provider.supportsVisionThumbnails)
      for preset in provider.presetModels {
        #expect(!preset.detail.isEmpty)
      }
    }
    #expect(!AIReviewLabels.presetModelDetail(for: "custom-model-v9").isEmpty)

    for mode in AIResponseLanguageMode.allCases {
      #expect(!mode.id.isEmpty && !mode.displayName.isEmpty && !mode.resolvedLanguageCode.isEmpty)
      _ = mode.resolvedAppLanguage
    }
  }

  /// 验证 AIReviewLabels 全部 13 个业务域、5 级审阅结论双语文案、连通提示与 13 种脱敏错误文案。
  @Test("AIReviewLabels covers all 13 domains, 5 verdicts in zh/en, and all 13 redacted errors")
  func aiReviewLabelsDomainsVerdictsAndErrors() {
    for domain in AIReviewDomain.allCases {
      #expect(!domain.id.isEmpty && !domain.displayName.isEmpty)
    }

    for verdict in AIReviewVerdictKind.allCases {
      #expect(!verdict.displayName.isEmpty && !verdict.shortBadgeLabel.isEmpty)
      #expect(!verdict.systemImage.isEmpty)
      #expect(verdict.isSafeForAutoSelection == (verdict == .safeToProceed))
      for lang in [AppLanguage.english, AppLanguage.chineseSimplified] {
        let copy = AIReviewLabels.mockVerdictCopy(verdict: verdict, title: "Item", language: lang)
        #expect(!copy.summary.isEmpty && !copy.rationale.isEmpty && !copy.suggestedAction.isEmpty)
      }
    }

    let okMsg = AIReviewLabels.connectionTestSucceeded(modelID: "gpt-5.4", latencyMillis: 45)
    #expect(okMsg.contains("gpt-5.4"))
    let failMsg = AIReviewLabels.connectionTestFailed(reason: "Bearer sk-proj-SecretKey99887766")
    #expect(!failMsg.contains("SecretKey99887766"))

    let allErrors: [AIReviewError] = [
      .notConfigured(.openAIAPI), .invalidEndpoint("http://127.0.0.1"), .invalidAPIKey,
      .oauthFailed("bad state"), .oauthCancelled, .oauthPortInUse(1_455),
      .codexAuthImportFailed("missing"),
      .httpError(statusCode: 502, message: "sk-proj-LeakedInError123456"),
      .networkFailure("offline"), .invalidResponse("malformed"), .responseTooLarge(16_777_216),
      .redirectBlocked("302"), .rateLimited("slow down"),
    ]
    for err in allErrors {
      #expect(!err.description.isEmpty && !err.debugDescription.isEmpty)
      #expect(!err.description.contains("LeakedInError123456"))
    }
  }

  /// 验证 AIReviewModels 置信度钳位与 Codable 编解码、AIProviderModels 状态及 EnvironmentValues 注入。
  @Test("AIReviewModels clamping/Codable, AIProviderModels defaults, and AIReviewEnvironment")
  @MainActor
  func aiModelsProviderDefaultsAndEnvironment() throws {
    #expect(AIReviewVerdict.clampConfidence(.nan) == 0.5)
    #expect(AIReviewVerdict.clampConfidence(.infinity) == 0.5)
    #expect(AIReviewVerdict.clampConfidence(-0.5) == 0.0)
    #expect(AIReviewVerdict.clampConfidence(0.84) == 0.84)
    #expect(AIReviewVerdict.clampConfidence(85.0) == 0.85)
    #expect(AIReviewVerdict.clampConfidence(150.0) == 1.0)

    let verdict = AIReviewVerdict(
      itemID: "item-42",
      verdict: .reviewCarefully,
      confidence: 88.0,
      summary: "Check first",
      rationale: "Shared config",
      suggestedAction: "Inspect",
      provider: .openAIAPI,
      modelID: "gpt-5.4-mini",
      reviewedAtEpochSecs: 1_750_000_000
    )
    #expect(verdict.id == "item-42")
    #expect(verdict.confidencePercent == 88)
    let encoded = try JSONEncoder().encode(verdict)
    let decoded = try JSONDecoder().decode(AIReviewVerdict.self, from: encoded)
    #expect(decoded == verdict)

    var cfg = AIProviderConfig(openAIAPIBaseURL: "   ", maxBatchSize: 0)
    cfg.setSelectedModel("   ", for: .openAIAPI)
    cfg.setSelectedModel("gpt-5.2-codex", for: .openAICodexOAuth)
    cfg.setSelectedModel("gemini-2.5-pro", for: .googleAIStudio)
    let norm = cfg.normalized()
    #expect(norm.openAIAPIBaseURL == AIProviderConfig.defaultOpenAIAPIBaseURL)
    #expect(norm.openAIAPIModel == AIProviderKind.openAIAPI.defaultModelID)
    #expect(norm.openAICodexModel == "gpt-5.2-codex")
    #expect(norm.googleAIStudioModel == "gemini-2.5-pro")
    #expect(norm.maxBatchSize == AIProviderConfig.minBatchSize)

    let suite = "dev.ohmymac.tests.cov.aicfg.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suite))
    defer { defaults.removePersistentDomain(forName: suite) }
    defaults.set(Data("broken-json".utf8), forKey: UserDefaultsAIProviderConfigStore.defaultsKey)
    let store = UserDefaultsAIProviderConfigStore(userDefaults: defaults)
    #expect(store.load() == AIProviderConfig())

    #expect(!AIProviderAuthStatus.unconfigured.isReady)
    #expect(
      AIProviderAuthStatus.apiKeyConfigured(maskedHint: "sk-...1", updatedAtEpochSecs: 1).isReady)
    #expect(
      AIProviderAuthStatus.oauthConnected(
        accountEmail: "a@b.com", accountID: "id", expiresAtEpochSecs: 10
      ).isReady
    )
    #expect(!AIProviderAuthStatus.oauthExpired(accountEmail: "a@b.com").isReady)

    let connResult = AIConnectionTestResult(
      provider: .openAIAPI,
      modelID: "gpt-5.4",
      succeeded: false,
      latencyMillis: -15,
      message: "Error sk-proj-HiddenKey99887766",
      testedAtEpochSecs: 10
    )
    #expect(connResult.latencyMillis == 0)
    #expect(!connResult.message.contains("HiddenKey99887766"))

    var openedConfig = false
    var openedQuick = false
    let actions = AIConfigActions(
      openModelConfig: { openedConfig = true },
      openQuickSetup: { openedQuick = true }
    )
    var env = EnvironmentValues()
    env.aiReviewCoordinator = AIReviewCoordinator.makeMock(configured: true)
    env.aiConfigActions = actions
    #expect(env.aiReviewCoordinator != nil)
    env.aiConfigActions?.openModelConfig()
    env.aiConfigActions?.openQuickSetup()
    #expect(openedConfig && openedQuick)
  }

  /// 验证 AITokenRedactor 对 URL 凭据/敏感查询参数/片段脱敏及 AIImageThumbnailEncoder 全部拒绝与压缩路径。
  @Test("AITokenRedactor scrubs URLs/fragments and AIImageThumbnailEncoder guards invalid inputs")
  func tokenRedactorURLAndThumbnailEncoderEdges() throws {
    let url = try #require(
      URL(
        string:
          "https://user:secretpass@gateway.example.com/v1?api_key=abc123&model=gpt-5.4#access_token=tok99&plain=ok&sk-proj-FragSecret123456"
      )
    )
    let scrubbedURL = AITokenRedactor.redactedURL(url)
    #expect(!scrubbedURL.contains("secretpass"))
    #expect(!scrubbedURL.contains("abc123"))
    #expect(!scrubbedURL.contains("tok99"))
    #expect(!scrubbedURL.contains("FragSecret123456"))
    #expect(scrubbedURL.contains("model=gpt-5.4"))

    let errText = AITokenRedactor.redactedError(
      AIRedactSampleError(detail: "Failed CustomSecretLongValue and CustomSecret"),
      extraSecrets: ["CustomSecret", "CustomSecretLongValue"]
    )
    #expect(!errText.contains("CustomSecret"))

    #expect(AIImageThumbnailEncoder.encodeThumbnailJPEG(atPath: "   ") == nil)
    let remoteURL = try #require(URL(string: "https://example.com/photo.jpg"))
    #expect(AIImageThumbnailEncoder.encodeThumbnailJPEG(at: remoteURL) == nil)

    let tempDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-cov-thumb-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    #expect(AIImageThumbnailEncoder.encodeThumbnailJPEG(at: tempDir) == nil)

    let emptyFile = tempDir.appendingPathComponent("empty.png")
    try Data().write(to: emptyFile)
    #expect(AIImageThumbnailEncoder.encodeThumbnailJPEG(at: emptyFile) == nil)

    let textFile = tempDir.appendingPathComponent("note.txt")
    try Data("not an image".utf8).write(to: textFile)
    #expect(AIImageThumbnailEncoder.encodeThumbnailJPEG(at: textFile) == nil)

    let noisePNG = tempDir.appendingPathComponent("noise.png")
    try writeSyntheticNoisePNG(to: noisePNG, width: 800, height: 800)
    let encoded = try #require(AIImageThumbnailEncoder.encodeThumbnailJPEG(atPath: noisePNG.path))
    #expect(!encoded.isEmpty && encoded.count <= AIImageThumbnailEncoder.maxOutputJPEGBytes)
  }

  /// 验证 AICredentialKeychainStore 脱敏提示、Codex OAuth 读写删、deleteAll、OSStatus 故障与内存替身。
  @Test(
    "AICredentialKeychainStore covers masked hints, OAuth CRUD, OSStatus failures, and in-memory store"
  )
  func aiCredentialKeychainStoreAllPaths() throws {
    #expect(
      AIAPIKeyCredential(apiKey: "sk-1234567890abcd", updatedAtEpochSecs: 1).maskedHint
        == "sk-...abcd")
    #expect(
      AIAPIKeyCredential(apiKey: "AIzaSy1234567890wxyz", updatedAtEpochSecs: 1).maskedHint
        == "AIza...wxyz"
    )
    #expect(
      AIAPIKeyCredential(apiKey: "customKeyToken9876", updatedAtEpochSecs: 1).maskedHint
        == "cust...9876"
    )

    let workingStore = KeychainAICredentialStore(
      serviceName: "dev.ohmymac.tests.cov.ai.kc.work",
      operations: Self.makeInMemoryAIOperations()
    )
    let apiCred = AIAPIKeyCredential(apiKey: "sk-proj-1234567890abcd", updatedAtEpochSecs: 100)
    let oauthCred = AICodexOAuthCredential(
      accessToken: "acc_1", refreshToken: "ref_1", expiresAtEpochSecs: 500, updatedAtEpochSecs: 100
    )
    #expect(throws: AIReviewError.invalidAPIKey) {
      try workingStore.saveAPIKey(apiCred, for: .openAICodexOAuth)
    }
    #expect(try workingStore.loadAPIKey(for: .openAICodexOAuth) == nil)
    try workingStore.deleteAPIKey(for: .openAICodexOAuth)

    try workingStore.saveAPIKey(apiCred, for: .openAIAPI)
    #expect(try workingStore.loadAPIKey(for: .openAIAPI) == apiCred)
    try workingStore.deleteAPIKey(for: .openAIAPI)
    #expect(try workingStore.loadAPIKey(for: .openAIAPI) == nil)

    try workingStore.saveCodexOAuth(oauthCred)
    #expect(try workingStore.loadCodexOAuth() == oauthCred)
    try workingStore.deleteCodexOAuth()
    #expect(try workingStore.loadCodexOAuth() == nil)

    try workingStore.saveAPIKey(apiCred, for: .googleAIStudio)
    try workingStore.saveCodexOAuth(oauthCred)
    try workingStore.deleteCredential(for: .googleAIStudio)
    #expect(try workingStore.loadAPIKey(for: .googleAIStudio) == nil)
    try workingStore.deleteAll()
    #expect(try workingStore.loadCodexOAuth() == nil)

    let updateFailSpy = FaultyAIKeychainSpy()
    updateFailSpy.updateStatuses = [errSecAuthFailed]
    let failStore1 = KeychainAICredentialStore(
      serviceName: "dev.ohmymac.tests.cov.ai.kc.f1",
      operations: updateFailSpy.makeOperations()
    )
    #expect(throws: AIReviewError.self) { try failStore1.saveCodexOAuth(oauthCred) }

    let addFailSpy = FaultyAIKeychainSpy()
    addFailSpy.updateStatuses = [errSecItemNotFound]
    addFailSpy.addStatus = errSecDiskFull
    let failStore2 = KeychainAICredentialStore(
      serviceName: "dev.ohmymac.tests.cov.ai.kc.f2",
      operations: addFailSpy.makeOperations()
    )
    #expect(throws: AIReviewError.self) { try failStore2.saveCodexOAuth(oauthCred) }

    let retryFailSpy = FaultyAIKeychainSpy()
    retryFailSpy.updateStatuses = [errSecItemNotFound, errSecParam]
    retryFailSpy.addStatus = errSecDuplicateItem
    let failStore3 = KeychainAICredentialStore(
      serviceName: "dev.ohmymac.tests.cov.ai.kc.f3",
      operations: retryFailSpy.makeOperations()
    )
    #expect(throws: AIReviewError.self) { try failStore3.saveCodexOAuth(oauthCred) }

    let loadDelFailSpy = FaultyAIKeychainSpy()
    loadDelFailSpy.copyStatus = errSecInteractionNotAllowed
    loadDelFailSpy.deleteStatus = errSecAuthFailed
    let failStore4 = KeychainAICredentialStore(
      serviceName: "dev.ohmymac.tests.cov.ai.kc.f4",
      operations: loadDelFailSpy.makeOperations()
    )
    #expect(throws: AIReviewError.self) { _ = try failStore4.loadCodexOAuth() }
    #expect(throws: AIReviewError.self) { try failStore4.deleteCodexOAuth() }

    let mem = InMemoryAICredentialStore()
    #expect(throws: AIReviewError.invalidAPIKey) {
      try mem.saveAPIKey(apiCred, for: .openAICodexOAuth)
    }
    try mem.saveAPIKey(apiCred, for: .openAIAPI)
    try mem.saveCodexOAuth(oauthCred)
    try mem.deleteCredential(for: .openAICodexOAuth)
    #expect(try mem.loadCodexOAuth() == nil)
    try mem.deleteCredential(for: .openAIAPI)
    #expect(try mem.loadAPIKey(for: .openAIAPI) == nil)
    try mem.saveAPIKey(apiCred, for: .googleAIStudio)
    try mem.deleteAll()
    #expect(try mem.loadAPIKey(for: .googleAIStudio) == nil)
  }

  /// 构造线程安全的内存字典版 AIKeychainOperations 供无宿主机污染 CRUD 测试使用。
  private static func makeInMemoryAIOperations() -> AIKeychainOperations {
    let box = InMemoryAIKeychainBox()
    return AIKeychainOperations(
      add: { query in
        box.lock.withLock {
          let dict = (query as NSDictionary) as? [String: Any] ?? [:]
          let key = dict[kSecAttrAccount as String] as? String ?? ""
          if box.data[key] != nil { return errSecDuplicateItem }
          box.data[key] = dict[kSecValueData as String] as? Data
          return errSecSuccess
        }
      },
      copyMatching: { query, out in
        box.lock.withLock {
          let dict = (query as NSDictionary) as? [String: Any] ?? [:]
          let key = dict[kSecAttrAccount as String] as? String ?? ""
          guard let val = box.data[key] else { return errSecItemNotFound }
          out?.pointee = val as CFData
          return errSecSuccess
        }
      },
      update: { query, attrs in
        box.lock.withLock {
          let q = (query as NSDictionary) as? [String: Any] ?? [:]
          let a = (attrs as NSDictionary) as? [String: Any] ?? [:]
          let key = q[kSecAttrAccount as String] as? String ?? ""
          guard box.data[key] != nil else { return errSecItemNotFound }
          box.data[key] = a[kSecValueData as String] as? Data
          return errSecSuccess
        }
      },
      delete: { query in
        box.lock.withLock {
          let dict = (query as NSDictionary) as? [String: Any] ?? [:]
          let key = dict[kSecAttrAccount as String] as? String ?? ""
          return box.data.removeValue(forKey: key) != nil ? errSecSuccess : errSecItemNotFound
        }
      }
    )
  }
}
