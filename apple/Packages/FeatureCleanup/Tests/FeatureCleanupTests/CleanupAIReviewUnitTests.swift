// 验证深度清理模块的 AI 审核输入映射、离线批次复核以及安全勾选护栏不变量。

import Foundation
import OhMyMacCore
import OhMyMacUI
import Testing

@testable import FeatureCleanup

/// 返回按条目 ID 定制结论的测试用 AI 复核服务桩。
private struct FixedCleanupAIReviewService: AIReviewServicing, Sendable {
  let verdictsByID: [String: AIReviewVerdictKind]

  /// 为输入列表中的每条记录返回预设结论等级并汇总批次结果。
  func review(
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    config: AIProviderConfig,
    contextHint: String?
  ) async throws -> AIReviewBatchResult {
    let modelID = config.selectedModel(for: config.activeProvider)
    let verdicts = items.map { item in
      let kind = verdictsByID[item.id] ?? .uncertain
      return AIReviewVerdict(
        itemID: item.id,
        verdict: kind,
        confidence: 0.94,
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

  /// 返回预设测试模型列表。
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
      latencyMillis: 10,
      message: "OK",
      testedAtEpochSecs: 1_700_000_000
    )
  }
}

/// 覆盖深度清理 AI 审核映射、目标选择与安全护栏不变量的单元测试套件。
@MainActor
@Suite("Unit: FeatureCleanup AI Review")
struct CleanupAIReviewUnitTests {
  /// 构造注入定制复核服务桩的测试用 AI 协调器。
  private func makeCoordinator(
    verdictsByID: [String: AIReviewVerdictKind],
    configured: Bool = true
  ) -> AIReviewCoordinator {
    let configStore = InMemoryAIProviderConfigStore()
    let keys: [AIProviderKind: AIAPIKeyCredential] =
      configured
      ? [.openAIAPI: AIAPIKeyCredential(apiKey: "sk-test-cleanup-123456", updatedAtEpochSecs: 1)]
      : [:]
    let credStore = InMemoryAICredentialStore(apiKeys: keys)
    let oauth = OpenAICodexOAuthClient(credentialStore: credStore)
    let service = FixedCleanupAIReviewService(verdictsByID: verdictsByID)
    return AIReviewCoordinator(
      configStore: configStore,
      credentialStore: credStore,
      codexOAuthClient: oauth,
      service: service,
      mutationBus: WorkspaceMutationBus()
    )
  }

  /// 验证清理条目到 AI 输入对象的元数据字段完整映射且绝不附带缩略图。
  @Test("CleanupItem maps full metadata fields into AIReviewItemInput without thumbnails")
  func itemInputMappingIncludesAllMetadata() {
    let item = CleanupItem(
      id: "xcode-derived-1",
      category: .xcodeAppleDev,
      subcategory: "DerivedData",
      title: "App-DerivedData",
      targetPath: "/Users/dev/Library/Developer/Xcode/DerivedData/App",
      resourceID: "xcode:derived:app",
      sizeBytes: 2_500_000_000,
      inactiveDays: 45,
      risk: .reviewRequired,
      action: .moveToTrash,
      recommendedSelected: false,
      reason: "Stale Xcode build output",
      rebuildHint: "Xcode rebuilds automatically on next compile",
      groupID: "grp-1",
      groupTitle: "Build Caches",
      isGroupPrimary: false,
      projectRoot: "/Users/dev/Projects/App",
      protectionReason: nil,
      metadataNotes: ["branch: main", "swift 6"]
    )

    let input = CleanupAIReviewSupport.makeItemInput(from: item)
    #expect(input.id == item.id)
    #expect(input.title == item.title)
    #expect(input.path == item.targetPath)
    #expect(input.sizeBytes == item.sizeBytes)
    #expect(input.thumbnailJPEGData == nil)
    #expect(input.metadata["inactive_days"] == "45")
    #expect(input.metadata["rebuild_hint"] == item.rebuildHint)
    #expect(input.metadata["project_root"] == item.projectRoot)
    #expect(input.metadata["is_group_primary"] == "false")
    #expect(input.metadata["metadata_notes"] == "branch: main; swift 6")
  }

  /// 验证批量审核优先筛选待复核与不可逆条目，并在无高关注条目时回退至全部可勾选项。
  @Test("Batch target selection prioritizes reviewRequired and irreversible CLI items")
  func batchTargetPrioritization() {
    let safeTrash = CleanupItem(
      id: "safe-1",
      category: .systemAndAppCaches,
      subcategory: "Cache",
      title: "App Cache",
      targetPath: "/Users/dev/Library/Caches/App",
      resourceID: "safe-1",
      sizeBytes: 1000,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: true,
      reason: "Rebuildable cache"
    )
    let reviewTrash = CleanupItem(
      id: "review-1",
      category: .largeOldFiles,
      subcategory: "Archive",
      title: "Old Backup.zip",
      targetPath: "/Users/dev/Downloads/Old Backup.zip",
      resourceID: "review-1",
      sizeBytes: 500_000_000,
      risk: .reviewRequired,
      action: .moveToTrash,
      recommendedSelected: false,
      reason: "Large archive"
    )
    let protectedItem = CleanupItem(
      id: "prot-1",
      category: .systemAndAppCaches,
      subcategory: "System",
      title: "Protected Cache",
      targetPath: "/System/Library/Caches/Core",
      resourceID: "prot-1",
      sizeBytes: 4000,
      risk: .protected,
      action: .advisoryOnly,
      recommendedSelected: false,
      reason: "System protected",
      protectionReason: "SIP protected"
    )

    let mixed = CleanupAIReviewSupport.batchTargets(from: [safeTrash, reviewTrash, protectedItem])
    #expect(mixed.map(\.id) == ["review-1"])

    let fallback = CleanupAIReviewSupport.batchTargets(from: [safeTrash, protectedItem])
    #expect(fallback.map(\.id) == ["safe-1"])
  }

  /// 构造涵盖安全、保留、可疑、受保护、主副本与破坏性动作的深度清理测试样本列表。
  private func makeGuardrailFixtures() -> [CleanupItem] {
    [
      CleanupItem(
        id: "review-safe",
        category: .devToolCaches,
        subcategory: "Gradle",
        title: "Gradle Cache",
        targetPath: "/Users/dev/.gradle/caches",
        resourceID: "review-safe",
        sizeBytes: 900_000,
        risk: .reviewRequired,
        action: .moveToTrash,
        recommendedSelected: false,
        reason: "Rebuildable cache"
      ),
      CleanupItem(
        id: "review-keep",
        category: .largeOldFiles,
        subcategory: "Document",
        title: "Tax-2025.pdf",
        targetPath: "/Users/dev/Documents/Tax-2025.pdf",
        resourceID: "review-keep",
        sizeBytes: 5_000_000,
        risk: .reviewRequired,
        action: .moveToTrash,
        recommendedSelected: false,
        reason: "Large document"
      ),
      CleanupItem(
        id: "review-suspicious",
        category: .orphanedAppLeftovers,
        subcategory: "Leftover",
        title: "Unknown Helper",
        targetPath: "/Users/dev/Library/Application Support/Unknown",
        resourceID: "review-suspicious",
        sizeBytes: 120_000,
        risk: .reviewRequired,
        action: .moveToTrash,
        recommendedSelected: false,
        reason: "Unknown leftover"
      ),
      CleanupItem(
        id: "protected-item",
        category: .systemAndAppCaches,
        subcategory: "System",
        title: "Protected System Item",
        targetPath: "/System/Library/Protected",
        resourceID: "protected-item",
        sizeBytes: 100_000,
        risk: .protected,
        action: .moveToTrash,
        recommendedSelected: false,
        reason: "Protected",
        protectionReason: "System protected"
      ),
      CleanupItem(
        id: "dup-primary",
        category: .duplicateFiles,
        subcategory: "Duplicate",
        title: "Report.pdf",
        targetPath: "/Users/dev/Documents/Report.pdf",
        resourceID: "dup-primary",
        sizeBytes: 400_000,
        risk: .reviewRequired,
        action: .moveToTrash,
        recommendedSelected: false,
        reason: "Primary copy",
        groupID: "dup-group-1",
        isGroupPrimary: true
      ),
      CleanupItem(
        id: "dup-secondary",
        category: .duplicateFiles,
        subcategory: "Duplicate",
        title: "Report copy.pdf",
        targetPath: "/Users/dev/Downloads/Report copy.pdf",
        resourceID: "dup-secondary",
        sizeBytes: 400_000,
        risk: .reviewRequired,
        action: .moveToTrash,
        recommendedSelected: false,
        reason: "Duplicate copy",
        groupID: "dup-group-1",
        isGroupPrimary: false
      ),
      CleanupItem(
        id: "destructive-empty-trash",
        category: .systemAndAppCaches,
        subcategory: "Trash",
        title: "Empty Trash",
        targetPath: "/Users/dev/.Trash",
        resourceID: "trash-vol",
        sizeBytes: 10_000,
        risk: .reviewRequired,
        action: .emptyTrashVolume,
        recommendedSelected: false,
        reason: "Irreversible trash empty"
      ),
    ]
  }

  /// 构造不可逆 Docker CLI 清理条目以验证 AI 自动勾选守卫会拦截非废纸篓不可逆动作。
  private func makeIrreversibleDockerFixture() -> CleanupItem {
    CleanupItem(
      id: "irreversible-docker-img",
      category: .devToolCaches,
      subcategory: "Docker",
      title: "postgres:16-alpine",
      targetPath: "docker:image:sha256:abc",
      resourceID: "sha256:abc",
      sizeBytes: 250_000_000,
      risk: .reviewRequired,
      action: .dockerImageRemove,
      recommendedSelected: false,
      reason: "Irreversible Docker CLI removal"
    )
  }

  /// 验证按 AI 建议勾选安全项绝不勾选受保护项、主副本、破坏性系统动作或建议保留/可疑条目。
  @Test("applyAISafeSelection enforces protected, primary, destructive, and non-safe guardrails")
  func applyAISafeSelectionEnforcesAllGuardrails() async {
    let items = makeGuardrailFixtures() + [makeIrreversibleDockerFixture()]
    let report = MockOhMyMacEngine.makeReport(
      items: items,
      dockerRuntime: nil,
      dockerAvailable: false
    )
    let store = CleanupStore(
      engine: StubCleanupEngine(cachedReport: report),
      mutationBus: WorkspaceMutationBus()
    )
    store.clearSelectionInCurrentFilter()

    let coordinator = makeCoordinator(
      verdictsByID: [
        "review-safe": .safeToProceed,
        "review-keep": .recommendKeep,
        "review-suspicious": .suspicious,
        "protected-item": .safeToProceed,
        "dup-primary": .safeToProceed,
        "dup-secondary": .safeToProceed,
        "destructive-empty-trash": .safeToProceed,
        "irreversible-docker-img": .safeToProceed,
      ]
    )
    let inputs = CleanupAIReviewSupport.makeInputs(from: items)
    let batch = await coordinator.review(domain: .deepCleanup, items: inputs)
    #expect(batch != nil)

    let aiSafeIDs = coordinator.safeItemIDs(among: items.map(\.id), in: .deepCleanup)
    let added = store.applyAISafeSelection(safeIDs: aiSafeIDs)

    #expect(added == 2)
    #expect(store.selectedIDs.contains("review-safe"))
    #expect(store.selectedIDs.contains("dup-secondary"))
    #expect(!store.selectedIDs.contains("review-keep"))
    #expect(!store.selectedIDs.contains("review-suspicious"))
    #expect(!store.selectedIDs.contains("protected-item"))
    #expect(!store.selectedIDs.contains("dup-primary"))
    #expect(!store.selectedIDs.contains("destructive-empty-trash"))
    #expect(!store.selectedIDs.contains("irreversible-docker-img"))

    let cautions = CleanupAIReviewSupport.cautionVerdicts(
      for: Array(items.prefix(3)),
      in: coordinator
    )
    #expect(cautions.map(\.item.id) == ["review-keep", "review-suspicious"])
  }

  /// 验证模拟协调器在离线环境下完成深度清理批次复核并正确统计结论分布与色调映射。
  @Test("Offline mock coordinator reviews deep cleanup items and tallies verdicts accurately")
  func mockCoordinatorBatchReviewAndTally() async {
    let coordinator = AIReviewCoordinator.makeMock(
      configured: true,
      mutationBus: WorkspaceMutationBus()
    )
    let cacheItem = CleanupItem(
      id: "mock-cache",
      category: .devToolCaches,
      subcategory: "Cache",
      title: "Build Cache",
      targetPath: "/Users/dev/Library/Caches/Build",
      resourceID: "mock-cache",
      sizeBytes: 20_000,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: true,
      reason: "Rebuildable cache"
    )
    let primaryItem = CleanupItem(
      id: "mock-primary",
      category: .duplicateFiles,
      subcategory: "Duplicate",
      title: "Primary Document",
      targetPath: "/Users/dev/Documents/Primary.pdf",
      resourceID: "mock-primary",
      sizeBytes: 30_000,
      risk: .reviewRequired,
      action: .moveToTrash,
      recommendedSelected: false,
      reason: "Keep primary",
      isGroupPrimary: true
    )

    let result = await coordinator.review(
      domain: .deepCleanup,
      items: CleanupAIReviewSupport.makeInputs(from: [cacheItem, primaryItem])
    )
    #expect(result != nil)
    let verdicts = [cacheItem, primaryItem].compactMap {
      coordinator.verdict(for: $0.id, in: .deepCleanup)
    }
    let counts = CleanupAIReviewSupport.tally(verdicts)
    #expect(counts.total == 2)
    #expect(counts.safe == 1)
    #expect(counts.keep == 1)
    #expect(CleanupAIReviewSupport.tone(for: .safeToProceed) == .safe)
    #expect(CleanupAIReviewSupport.tone(for: .suspicious) == .suspicious)
  }
}
