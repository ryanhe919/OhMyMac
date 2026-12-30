// 验证菜单栏废纸篓应用卸载残留提议的 AI 审核输入转换、离线复核与安全勾选护栏不变量。

import Foundation
import OhMyMacCore
import OhMyMacUI
import Testing

@testable import FeatureMenuBar

/// 返回按残留 ID 定制结论的菜单栏测试用 AI 复核服务桩。
private struct FixedMenuBarAIReviewService: AIReviewServicing, Sendable {
  let verdictsByID: [String: AIReviewVerdictKind]

  /// 按预设映射返回废纸篓应用卸载残留的 AI 审核结论批次。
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
        confidence: 0.93,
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
      batchSummary: "Reviewed \(items.count) leftovers",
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
      latencyMillis: 9,
      message: "OK",
      testedAtEpochSecs: 1_700_000_000
    )
  }
}

/// 覆盖菜单栏废纸篓应用残留 AI 审核转换与安全勾选护栏的单元测试套件。
@MainActor
@Suite("Unit: FeatureMenuBar AI Review")
struct MenuBarAIReviewUnitTests {
  /// 构造注入定制复核服务桩的测试用 AI 协调器。
  private func makeCoordinator(
    verdictsByID: [String: AIReviewVerdictKind]
  ) -> AIReviewCoordinator {
    let configStore = InMemoryAIProviderConfigStore()
    let credStore = InMemoryAICredentialStore(apiKeys: [
      .openAIAPI: AIAPIKeyCredential(apiKey: "sk-test-menubar-123456", updatedAtEpochSecs: 1)
    ])
    let oauth = OpenAICodexOAuthClient(credentialStore: credStore)
    let service = FixedMenuBarAIReviewService(verdictsByID: verdictsByID)
    return AIReviewCoordinator(
      configStore: configStore,
      credentialStore: credStore,
      codexOAuthClient: oauth,
      service: service,
      mutationBus: WorkspaceMutationBus()
    )
  }

  /// 构造包含精确、启发式、受保护与管理员权限残留项的废纸篓提议样本。
  private func makeSampleOffer() -> TrashAppLeftoverOffer {
    let leftovers = [
      AssociatedArtifact(
        id: "mb-exact",
        path: "/Users/dev/Library/Caches/com.vendor.demo",
        displayName: "com.vendor.demo",
        sizeBytes: 12_000_000,
        confidence: .exact,
        category: .cache,
        reason: "Exact bundle ID"
      ),
      AssociatedArtifact(
        id: "mb-heur-safe",
        path: "/Users/dev/Library/Logs/DemoApp",
        displayName: "DemoApp Logs",
        sizeBytes: 4_000_000,
        confidence: .heuristic,
        category: .logs,
        reason: "Matched app name"
      ),
      AssociatedArtifact(
        id: "mb-heur-keep",
        path: "/Users/dev/Library/Application Support/DemoShared",
        displayName: "DemoShared",
        sizeBytes: 30_000_000,
        confidence: .heuristic,
        category: .userData,
        reason: "Shared folder"
      ),
      AssociatedArtifact(
        id: "mb-protected",
        path: "/System/Library/Caches/DemoProtected",
        displayName: "DemoProtected",
        sizeBytes: 1_000_000,
        confidence: .heuristic,
        category: .cache,
        reason: "Protected path",
        isProtected: true
      ),
      AssociatedArtifact(
        id: "mb-admin",
        path: "/Library/LaunchDaemons/com.vendor.demo.plist",
        displayName: "com.vendor.demo.plist",
        sizeBytes: 8_192,
        confidence: .heuristic,
        category: .privilegedHelper,
        reason: "Root daemon",
        requiresAdmin: true
      ),
    ]
    return TrashAppLeftoverOffer(
      id: "offer-demo-1",
      appName: "DemoApp",
      bundleID: "com.vendor.demo",
      trashedAppPath: "/Users/dev/.Trash/DemoApp.app",
      leftoverPaths: leftovers,
      totalLeftoverBytes: 47_008_192,
      detectedAtEpochSecs: 1_700_000_000
    )
  }

  /// 验证废纸篓应用残留提议完整附带母应用名称与 Bundle ID 上下文且严守保护与管理员护栏。
  @Test(
    "Trashed app leftover mapping carries app context and safe-selection blocks protected/admin")
  func leftoverMappingAndSafeSelectionGuardrails() async {
    let offer = makeSampleOffer()

    let allInputs = MenuBarAIReviewSupport.makeInputs(from: offer)
    #expect(allInputs.count == 5)
    #expect(allInputs[0].metadata["parent_app_name"] == "DemoApp")
    #expect(allInputs[0].metadata["parent_bundle_id"] == "com.vendor.demo")
    #expect(allInputs[0].metadata["trashed_app_path"] == offer.trashedAppPath)
    #expect(allInputs.allSatisfy { $0.thumbnailJPEGData == nil })

    let selectableInputs = MenuBarAIReviewSupport.makeInputs(from: offer, selectableOnly: true)
    #expect(selectableInputs.count == 3)

    let coordinator = makeCoordinator(verdictsByID: [
      "mb-exact": .safeToProceed,
      "mb-heur-safe": .safeToProceed,
      "mb-heur-keep": .recommendKeep,
      "mb-protected": .safeToProceed,
      "mb-admin": .safeToProceed,
    ])
    let batch = await coordinator.review(
      domain: .softwareLeftovers,
      items: allInputs,
      contextHint: offer.appName
    )
    #expect(batch != nil)

    let aiSafeIDs = coordinator.safeItemIDs(
      among: offer.leftoverPaths.map(\.id),
      in: .softwareLeftovers
    )
    let merged = MenuBarAIReviewSupport.mergeAISafeSelection(
      current: ["mb-exact"],
      offer: offer,
      aiSafeIDs: aiSafeIDs
    )

    #expect(merged == ["mb-exact", "mb-heur-safe"])
    #expect(!merged.contains("mb-heur-keep"))
    #expect(!merged.contains("mb-protected"))
    #expect(!merged.contains("mb-admin"))

    let counts = MenuBarAIReviewSupport.tally(batch?.verdicts ?? [])
    #expect(counts.safe == 4)
    #expect(counts.keep == 1)
    #expect(MenuBarAIReviewSupport.tone(for: .recommendKeep) == .keep)
  }
}
