// 验证安全与隐私工作区 AI 复核输入构建、纯元数据脱敏、未配置回退与隐私安全勾选护栏。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureProtection

/// 确定性可编程 AI 复核测试桩，用于验证各结论等级下的筛选与安全边界行为。
private final class ProtectionStubAIReviewService: AIReviewServicing, Sendable {
  private let verdictsByItemID: [String: AIReviewVerdictKind]

  /// 使用条目 ID 到目标结论等级的静态映射初始化测试桩。
  init(verdictsByItemID: [String: AIReviewVerdictKind]) {
    self.verdictsByItemID = verdictsByItemID
  }

  /// 按预置映射返回确定性批量复核结论且不访问网络。
  func review(
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    config: AIProviderConfig,
    contextHint: String?
  ) async throws -> AIReviewBatchResult {
    let verdicts = items.map { item in
      let kind = verdictsByItemID[item.id] ?? .uncertain
      return AIReviewVerdict(
        itemID: item.id,
        verdict: kind,
        confidence: 0.94,
        summary: "Summary for \(item.title)",
        rationale: "Metadata rationale for \(item.id)",
        suggestedAction: "Advisory action only",
        provider: config.activeProvider,
        modelID: config.selectedModel(for: config.activeProvider),
        reviewedAtEpochSecs: 1_775_000_000
      )
    }
    return AIReviewBatchResult(
      domain: domain,
      verdicts: verdicts,
      batchSummary: "Reviewed \(verdicts.count) items",
      provider: config.activeProvider,
      modelID: config.selectedModel(for: config.activeProvider),
      usedThumbnails: false,
      reviewedAtEpochSecs: 1_775_000_000
    )
  }

  /// 返回静态模型列表供测试使用。
  func fetchModels(for provider: AIProviderKind, config: AIProviderConfig) async throws -> [String]
  {
    provider.presetModels.map(\.id)
  }

  /// 返回成功连接测试结果。
  func testConnection(
    for provider: AIProviderKind,
    config: AIProviderConfig
  ) async -> AIConnectionTestResult {
    AIConnectionTestResult(
      provider: provider,
      modelID: config.selectedModel(for: provider),
      succeeded: true,
      latencyMillis: 10,
      message: "OK",
      testedAtEpochSecs: 1_775_000_000
    )
  }
}

/// 覆盖恶意软件、实时告警、隔离区、TCC 权限与隐私痕迹 AI 复核集成的单元测试套件。
@Suite("FeatureProtection AI Review Unit Tests")
@MainActor
struct ProtectionAIReviewUnitTests {
  /// 构造注入指定测试桩的已配置主线程 AI 复核协调器。
  private static func makeCoordinator(
    verdictsByItemID: [String: AIReviewVerdictKind]
  ) -> AIReviewCoordinator {
    let credStore = InMemoryAICredentialStore(apiKeys: [
      .openAIAPI: AIAPIKeyCredential(
        apiKey: "sk-test-protection-123456",
        updatedAtEpochSecs: 1_775_000_000
      )
    ])
    return AIReviewCoordinator(
      configStore: InMemoryAIProviderConfigStore(),
      credentialStore: credStore,
      codexOAuthClient: OpenAICodexOAuthClient(credentialStore: credStore),
      service: ProtectionStubAIReviewService(verdictsByItemID: verdictsByItemID),
      mutationBus: WorkspaceMutationBus()
    )
  }

  /// 验证恶意软件威胁、实时告警与隔离区条目输入映射仅包含脱敏元数据且不携带缩略图或正文。
  @Test("Malware, realtime alert, and quarantine inputs map structured metadata only")
  func malwareRealtimeAndQuarantineInputMapping() throws {
    let threat = MalwareThreat(
      id: "threat-01",
      ruleID: "HEUR-SCRIPT-007",
      ruleName: "Suspicious Shell Persistence",
      family: "OSX.MockAdware",
      severity: .high,
      layer: .heuristicScript,
      filePath: "/Users/alice/Downloads/installer.sh",
      archiveMember: "payload/run.sh",
      sha256Hex: "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567",
      fileSizeBytes: 8_192,
      description: "Encoded curl pipe to shell detected",
      matchedIndicators: ["curl -fsSL", "base64 -d"],
      canQuarantine: true
    )
    let threatInput = ProtectionAIReviewSupport.makeThreatInput(threat)
    #expect(threatInput.id == "threat:threat-01")
    #expect(threatInput.thumbnailJPEGData == nil)
    #expect(threatInput.metadata["ruleID"] == "HEUR-SCRIPT-007")
    #expect(threatInput.metadata["detectionLayer"] == "heuristic_script")
    #expect(threatInput.metadata["archiveMember"] == "payload/run.sh")
    #expect(threatInput.metadata["matchedIndicators"]?.contains("curl -fsSL") == true)

    let alert = RealtimeMalwareAlert(
      id: "alert-99",
      threat: threat,
      source: .fsEventsRealtime,
      detectedAtEpochSecs: 1_775_000_123
    )
    let alertInput = ProtectionAIReviewSupport.makeRealtimeAlertInput(alert)
    #expect(alertInput.id == "realtime:alert-99")
    #expect(alertInput.metadata["alertSource"] == "fsevents_realtime")
    #expect(alertInput.thumbnailJPEGData == nil)

    let entry = QuarantineEntry(
      id: "quar-42",
      originalPath: "/Users/alice/Library/LaunchAgents/com.bad.agent.plist",
      fileName: "com.bad.agent.plist",
      sha256Hex: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
      fileSizeBytes: 1_024,
      originalMode: 0o644,
      ruleID: "YARA-001",
      ruleName: "Persistence Agent",
      family: "OSX.Agent",
      severity: .critical,
      reason: "Unauthorized launch agent",
      quarantinedAtEpochSecs: 1_775_000_200
    )
    let quarantineInput = ProtectionAIReviewSupport.makeQuarantineInput(entry)
    #expect(quarantineInput.id == "quarantine:quar-42")
    #expect(quarantineInput.metadata["ruleID"] == "YARA-001")
    #expect(quarantineInput.metadata["family"] == "OSX.Agent")
    #expect(quarantineInput.thumbnailJPEGData == nil)

    let json = try AIReviewPromptBuilder.userPromptJSON(
      domain: .protectionMalware,
      items: [threatInput, alertInput, quarantineInput],
      homeDirectoryPath: "/Users/alice"
    )
    #expect(!json.contains("/Users/alice"))
    #expect(json.contains("~/Downloads/installer.sh"))
  }

  /// 验证 TCC 应用权限汇总与隐私痕迹输入构造包含完整结构化安全特征并支持离线模拟复核。
  @Test("TCC permissions and privacy inputs map required flags and complete mock review")
  func permissionsAndPrivacyMockReview() async throws {
    let entry = TccAuditEntry(
      clientBundleID: "com.unknown.helper",
      clientDisplayName: "Unknown Helper",
      service: "kTCCServiceAccessibility",
      tccutilServiceName: "Accessibility",
      serviceDisplayName: "Accessibility",
      symbolName: "accessibility",
      allowed: true,
      scope: .system,
      riskLevel: .critical,
      settingsURL: nil,
      isInstalled: false,
      codeSignStatus: .unsigned,
      isAppleSystemApp: false,
      canRevokeViaTccutil: true
    )
    let app = TccAppPermissionSummary(
      clientBundleID: "com.unknown.helper",
      displayName: "Unknown Helper",
      entries: [entry],
      allowedCount: 1,
      criticalCount: 1,
      isInstalled: false,
      codeSignStatus: .unsigned,
      isAppleSystemApp: false,
      isLeftoverOrphan: true,
      isUnsignedOrBrokenSignature: true,
      hasHighRiskCombo: true,
      highRiskComboReasons: ["Accessibility + ScreenCapture"]
    )
    let permInput = ProtectionAIReviewSupport.makePermissionAppInput(app)
    #expect(permInput.id == "com.unknown.helper")
    #expect(permInput.metadata["hasHighRiskCombo"] == "true")
    #expect(permInput.metadata["isUnsignedOrBrokenSignature"] == "true")
    #expect(permInput.metadata["isLeftoverOrphan"] == "true")
    #expect(permInput.metadata["allowedServices"]?.contains("kTCCServiceAccessibility") == true)

    let coordinator = AIReviewCoordinator.makeMock(configured: true)
    let batch = try #require(
      await coordinator.review(domain: .protectionPermissions, items: [permInput])
    )
    #expect(batch.verdicts.count == 1)
    #expect(batch.verdicts[0].verdict == .suspicious)
  }

  /// 验证隐私痕迹按 AI 建议安全勾选严格排除运行中锁定项、不可选项及非安全结论项且不自动清理。
  @Test("Privacy AI safe-selection strictly excludes locked, running, and non-safe findings")
  func privacySafeSelectionExcludesLockedAndNonSafeFindings() async {
    let safeCache = PrivacyFinding(
      id: "chrome-cache",
      category: .browserCache,
      browser: .chrome,
      title: "Chrome Cache",
      subtitle: "~/Library/Caches/Google/Chrome",
      sizeBytes: 50_000_000,
      itemCount: 120,
      browserRunning: false,
      isSelectable: true
    )
    let runningLocked = PrivacyFinding(
      id: "safari-running-cache",
      category: .browserCache,
      browser: .safari,
      title: "Safari Cache (Running)",
      subtitle: "~/Library/Caches/com.apple.Safari",
      sizeBytes: 30_000_000,
      itemCount: 80,
      browserRunning: true,
      isSelectable: true
    )
    let nonSelectable = PrivacyFinding(
      id: "wifi-locked",
      category: .wifiHistory,
      browser: nil,
      title: "Protected Wi-Fi",
      subtitle: "en0",
      sizeBytes: 0,
      itemCount: 1,
      browserRunning: false,
      isSelectable: false
    )
    let cookieCaution = PrivacyFinding(
      id: "chrome-cookies",
      category: .browserCookies,
      browser: .chrome,
      title: "Chrome Cookies",
      subtitle: "Cookies DB",
      sizeBytes: 1_200_000,
      itemCount: 45,
      browserRunning: false,
      whitelistedCookieCount: 3,
      isSelectable: true
    )

    let findings = [safeCache, runningLocked, nonSelectable, cookieCaution]
    let report = PrivacyScanReport(
      findings: findings,
      cookieWhitelist: ["github.com"],
      runningBrowsers: [.safari]
    )
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = PrivacyStore(
      engine: engine, initialReport: report, autoScanOnAppear: false,
      mutationBus: WorkspaceMutationBus())

    let coordinator = Self.makeCoordinator(verdictsByItemID: [
      "chrome-cache": .safeToProceed,
      "safari-running-cache": .safeToProceed,
      "wifi-locked": .safeToProceed,
      "chrome-cookies": .reviewCarefully,
    ])
    let inputs = findings.map(ProtectionAIReviewSupport.makePrivacyFindingInput(_:))
    let wifiInput = inputs.first { $0.id == "wifi-locked" }
    #expect(wifiInput?.title == "Wi-Fi Network (en0)")
    #expect(wifiInput?.title.contains("Protected Wi-Fi") == false)
    _ = await coordinator.review(domain: .protectionPrivacy, items: inputs)

    ProtectionAIReviewSupport.applyAISafePrivacySelection(to: store, coordinator: coordinator)

    #expect(store.selectedFindingIDs == ["chrome-cache"])
    #expect(!store.selectedFindingIDs.contains("safari-running-cache"))
    #expect(!store.selectedFindingIDs.contains("wifi-locked"))
    #expect(!store.selectedFindingIDs.contains("chrome-cookies"))
    #expect(store.lastCleanReport == nil)
    #expect(!store.isCleaning)
  }

  /// 验证未配置 AI 模型时点击复核会触发快捷接入回调而非静默失败。
  @Test("Unconfigured coordinator triggers quick setup callback gracefully")
  func unconfiguredCoordinatorOpensQuickSetup() {
    let coordinator = AIReviewCoordinator.makeMock(configured: false)
    var quickSetupInvocations = 0
    let actions = AIConfigActions(
      openModelConfig: {},
      openQuickSetup: { quickSetupInvocations += 1 }
    )
    let finding = PrivacyFinding(
      id: "recent-docs",
      category: .systemRecentItems,
      title: "Recent Items",
      subtitle: "macOS"
    )
    ProtectionAIReviewSupport.triggerReview(
      coordinator: coordinator,
      configActions: actions,
      domain: .protectionPrivacy,
      items: [ProtectionAIReviewSupport.makePrivacyFindingInput(finding)]
    )
    #expect(quickSetupInvocations == 1)
    #expect(coordinator.verdicts(in: .protectionPrivacy).isEmpty)
  }
}
