// 验证软件管理模块的启发式残留、孤立目录、应用安全签名与扩展插件 AI 审核映射及安全勾选护栏。

import Foundation
import OhMyMacCore
import OhMyMacUI
import Testing

@testable import FeatureSoftware

/// 返回按条目 ID 预设结论的软件管理测试用 AI 复核服务桩。
private struct FixedSoftwareAIReviewService: AIReviewServicing, Sendable {
  let verdictsByID: [String: AIReviewVerdictKind]

  /// 为输入条目返回定制结论并生成批次复核结果。
  func review(
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    config: AIProviderConfig,
    contextHint: String?
  ) async throws -> AIReviewBatchResult {
    let modelID = config.selectedModel(for: config.activeProvider)
    let verdicts = items.map { item in
      AIReviewVerdict(
        itemID: item.id,
        verdict: verdictsByID[item.id] ?? .uncertain,
        confidence: 0.90,
        summary: "Summary for \(item.title)",
        rationale: "Rationale for \(item.title)",
        suggestedAction: "Action for \(item.title)",
        provider: config.activeProvider,
        modelID: modelID,
        reviewedAtEpochSecs: 1_700_000_000
      )
    }
    return AIReviewBatchResult(
      domain: domain,
      verdicts: verdicts,
      batchSummary: "Reviewed \(items.count) items",
      provider: config.activeProvider,
      modelID: modelID,
      usedThumbnails: false,
      reviewedAtEpochSecs: 1_700_000_000
    )
  }

  /// 返回测试用默认模型列表。
  func fetchModels(for provider: AIProviderKind, config: AIProviderConfig) async throws -> [String]
  {
    [provider.defaultModelID]
  }

  /// 返回测试用连通性成功结果。
  func testConnection(
    for provider: AIProviderKind,
    config: AIProviderConfig
  ) async -> AIConnectionTestResult {
    AIConnectionTestResult(
      provider: provider,
      modelID: provider.defaultModelID,
      succeeded: true,
      latencyMillis: 12,
      message: "OK",
      testedAtEpochSecs: 1_700_000_000
    )
  }
}

/// 覆盖软件管理四大 AI 审核子域映射与安全勾选护栏的单元测试套件。
@MainActor
@Suite("Unit: FeatureSoftware AI Review")
struct SoftwareAIReviewUnitTests {
  /// 构造注入定制复核服务桩的测试用 AI 协调器。
  private func makeCoordinator(
    verdictsByID: [String: AIReviewVerdictKind]
  ) -> AIReviewCoordinator {
    let configStore = InMemoryAIProviderConfigStore()
    let credStore = InMemoryAICredentialStore(apiKeys: [
      .openAIAPI: AIAPIKeyCredential(apiKey: "sk-test-software-123456", updatedAtEpochSecs: 1)
    ])
    let oauth = OpenAICodexOAuthClient(credentialStore: credStore)
    let service = FixedSoftwareAIReviewService(verdictsByID: verdictsByID)
    return AIReviewCoordinator(
      configStore: configStore,
      credentialStore: credStore,
      codexOAuthClient: oauth,
      service: service, mutationBus: WorkspaceMutationBus()
    )
  }

  /// 验证启发式残留的输入映射及安全勾选护栏严格阻断受保护项、管理员项、精确项与非安全项。
  @Test("Heuristic leftovers mapping and safe-selection guardrail block protected and admin items")
  func heuristicLeftoverMappingAndGuardrails() async {
    let app = SoftwareItem(
      id: "app-sketch",
      name: "Sketch",
      bundleID: "com.bohemiancoding.sketch3",
      version: "100.1",
      source: .appBundle,
      installPath: "/Applications/Sketch.app"
    )
    let safeHeuristic = AssociatedArtifact(
      id: "h-safe",
      path: "/Users/dev/Library/Caches/sketch-old",
      displayName: "sketch-old",
      sizeBytes: 2_048_000,
      confidence: .heuristic,
      category: .cache,
      reason: "Matched app name token"
    )
    let keepHeuristic = AssociatedArtifact(
      id: "h-keep",
      path: "/Users/dev/Library/Application Support/SketchPlugins",
      displayName: "SketchPlugins",
      sizeBytes: 8_192_000,
      confidence: .heuristic,
      category: .userData,
      reason: "Matched app name token"
    )
    let protectedHeuristic = AssociatedArtifact(
      id: "h-prot",
      path: "/System/Library/Caches/sketch-protected",
      displayName: "sketch-protected",
      sizeBytes: 1024,
      confidence: .heuristic,
      category: .cache,
      reason: "Protected path",
      isProtected: true
    )
    let adminHeuristic = AssociatedArtifact(
      id: "h-admin",
      path: "/Library/Application Support/sketch-admin",
      displayName: "sketch-admin",
      sizeBytes: 4096,
      confidence: .heuristic,
      category: .userData,
      reason: "Requires admin",
      requiresAdmin: true
    )
    let exactArtifact = AssociatedArtifact(
      id: "e-exact",
      path: "/Users/dev/Library/Caches/com.bohemiancoding.sketch3",
      displayName: "com.bohemiancoding.sketch3",
      sizeBytes: 500_000,
      confidence: .exact,
      category: .cache,
      reason: "Exact bundle ID"
    )

    let input = SoftwareAIReviewSupport.makeArtifactInput(from: safeHeuristic, relatedApp: app)
    #expect(input.metadata["related_app_name"] == "Sketch")
    #expect(input.metadata["related_bundle_id"] == "com.bohemiancoding.sketch3")
    #expect(input.metadata["confidence"] == "heuristic")
    #expect(input.thumbnailJPEGData == nil)

    let coordinator = makeCoordinator(verdictsByID: [
      "h-safe": .safeToProceed,
      "h-keep": .recommendKeep,
      "h-prot": .safeToProceed,
      "h-admin": .safeToProceed,
      "e-exact": .safeToProceed,
    ])
    let all = [safeHeuristic, keepHeuristic, protectedHeuristic, adminHeuristic, exactArtifact]
    let inputs = all.map { SoftwareAIReviewSupport.makeArtifactInput(from: $0, relatedApp: app) }
    let batch = await coordinator.review(domain: .softwareLeftovers, items: inputs)
    #expect(batch != nil)

    let aiSafe = coordinator.safeItemIDs(among: all.map(\.id), in: .softwareLeftovers)
    let eligible = SoftwareAIReviewSupport.safeSelectableHeuristicArtifactIDs(
      from: all,
      aiSafeIDs: aiSafe
    )
    #expect(eligible == ["h-safe"])
  }

  /// 验证孤立残留分组输入映射及按 AI 安全建议勾选时跳过受保护和需管理员权限的子文件。
  @Test("Orphan leftover group safe selection excludes protected and admin artifacts")
  func orphanGroupMappingAndSafeSelection() async {
    let safeChild = AssociatedArtifact(
      id: "orphan-a1",
      path: "/Users/dev/Library/Caches/com.old.app",
      displayName: "com.old.app",
      sizeBytes: 1_500_000,
      confidence: .heuristic,
      category: .cache,
      reason: "Orphan cache"
    )
    let adminChild = AssociatedArtifact(
      id: "orphan-a2",
      path: "/Library/Application Support/OldApp",
      displayName: "OldApp",
      sizeBytes: 2_500_000,
      confidence: .heuristic,
      category: .userData,
      reason: "System-wide data",
      requiresAdmin: true
    )
    let keepChild = AssociatedArtifact(
      id: "orphan-b1",
      path: "/Users/dev/Library/Application Support/KeepApp",
      displayName: "KeepApp",
      sizeBytes: 900_000,
      confidence: .heuristic,
      category: .userData,
      reason: "User data"
    )
    let safeGroup = OrphanLeftoverGroup(
      id: "grp-safe",
      inferredName: "OldApp",
      bundleID: "com.old.app",
      confidence: .heuristic,
      totalBytes: 4_000_000,
      artifacts: [safeChild, adminChild]
    )
    let keepGroup = OrphanLeftoverGroup(
      id: "grp-keep",
      inferredName: "KeepApp",
      bundleID: "com.keep.app",
      confidence: .heuristic,
      totalBytes: 900_000,
      artifacts: [keepChild]
    )

    let input = SoftwareAIReviewSupport.makeOrphanGroupInput(from: safeGroup)
    #expect(input.id == "grp-safe")
    #expect(input.metadata["bundle_id"] == "com.old.app")
    #expect(input.metadata["artifact_count"] == "2")
    #expect(input.metadata["paths_summary"]?.isEmpty == false)

    let store = SoftwareStore(engine: MockOhMyMacEngine(), mutationBus: WorkspaceMutationBus())
    store.selectedSpaceArtifactIDs.removeAll()
    let coordinator = makeCoordinator(verdictsByID: [
      "grp-safe": .safeToProceed,
      "grp-keep": .recommendKeep,
    ])
    _ = await coordinator.review(
      domain: .softwareLeftovers,
      items: [safeGroup, keepGroup].map(SoftwareAIReviewSupport.makeOrphanGroupInput(from:))
    )
    let safeGroupIDs = coordinator.safeItemIDs(
      among: [safeGroup.id, keepGroup.id],
      in: .softwareLeftovers
    )
    let added = store.applyAISafeOrphanSelection(
      groups: [safeGroup, keepGroup],
      safeGroupIDs: safeGroupIDs
    )

    #expect(added == 1)
    #expect(store.selectedSpaceArtifactIDs == ["orphan-a1"])
  }

  /// 验证应用签名公证安全评估与扩展插件元数据映射完整且接入离线复核服务正常。
  @Test("Software security and extension inputs capture trust and host metadata cleanly")
  func securityAndExtensionInputsMapping() async {
    let app = SoftwareItem(
      id: "app-unsigned",
      name: "LegacyTool",
      bundleID: "com.example.legacy",
      version: "1.0",
      source: .appBundle,
      installPath: "/Applications/LegacyTool.app",
      architecture: .intel,
      diskBytes: 12_000_000,
      codeSignStatus: .unsigned,
      signingTeamID: "TEAM12345",
      notarizationStatus: .notNotarized,
      isLegacy32Bit: true
    )
    let secInput = SoftwareAIReviewSupport.makeSoftwareSecurityInput(from: app)
    #expect(secInput.metadata["code_sign_status"] == CodeSignStatus.unsigned.rawValue)
    #expect(secInput.metadata["signing_team_id"] == "TEAM12345")
    #expect(secInput.metadata["notarization_status"] == NotarizationStatus.notNotarized.rawValue)
    #expect(secInput.metadata["is_legacy_32bit"] == "true")

    let ext = ExtensionItem(
      id: "ext-1",
      name: "AudioUnitFX",
      identifier: "com.vendor.audiounit",
      category: .audioPlugin,
      scope: .user,
      path: "/Users/dev/Library/Audio/Plug-Ins/Components/AudioUnitFX.component",
      hostAppName: "Logic Pro",
      hostBundleID: "com.apple.logic10",
      browserName: nil,
      version: "2.4",
      sizeBytes: 6_500_000,
      isEnabled: true,
      canToggle: false,
      canRemove: true,
      isProtected: false,
      extensionPoint: "com.apple.AudioUnit"
    )
    let extInput = SoftwareAIReviewSupport.makeExtensionInput(from: ext)
    #expect(extInput.metadata["identifier"] == "com.vendor.audiounit")
    #expect(extInput.metadata["host_app_name"] == "Logic Pro")
    #expect(extInput.metadata["host_bundle_id"] == "com.apple.logic10")
    #expect(extInput.metadata["extension_point"] == "com.apple.AudioUnit")

    let mockCoordinator = AIReviewCoordinator.makeMock(configured: true)
    let secBatch = await mockCoordinator.review(domain: .softwareSecurity, items: [secInput])
    let extBatch = await mockCoordinator.review(domain: .softwareExtensions, items: [extInput])
    #expect(secBatch?.verdicts.count == 1)
    #expect(extBatch?.verdicts.count == 1)
    #expect(mockCoordinator.verdict(for: app.id, in: .softwareSecurity)?.verdict == .suspicious)
  }
}
