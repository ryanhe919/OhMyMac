// 验证空间透镜节点、跨层级待清理清单与文件粉碎机目标 AI 复核映射及警示传播逻辑。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureSpaceLens

/// 空间透镜与文件粉碎机单测用确定性 AI 复核服务桩。
private final class SpaceLensStubAIReviewService: AIReviewServicing, Sendable {
  private let verdictsByItemID: [String: AIReviewVerdictKind]

  /// 初始化按条目标识返回固定结论的离线复核桩。
  init(verdictsByItemID: [String: AIReviewVerdictKind]) {
    self.verdictsByItemID = verdictsByItemID
  }

  /// 返回预置批量结论且绝不执行网络或磁盘读取。
  func review(
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    config: AIProviderConfig,
    contextHint: String?
  ) async throws -> AIReviewBatchResult {
    let verdicts = items.map { item in
      AIReviewVerdict(
        itemID: item.id,
        verdict: verdictsByItemID[item.id] ?? .uncertain,
        confidence: 0.90,
        summary: "Assessment for \(item.title)",
        rationale: "Path metadata evaluation",
        suggestedAction: "Review carefully before acting",
        provider: config.activeProvider,
        modelID: config.selectedModel(for: config.activeProvider),
        reviewedAtEpochSecs: 1_775_000_000
      )
    }
    return AIReviewBatchResult(
      domain: domain,
      verdicts: verdicts,
      batchSummary: "Reviewed \(verdicts.count) space lens targets",
      provider: config.activeProvider,
      modelID: config.selectedModel(for: config.activeProvider),
      usedThumbnails: false,
      reviewedAtEpochSecs: 1_775_000_000
    )
  }

  /// 返回静态模型列表。
  func fetchModels(for provider: AIProviderKind, config: AIProviderConfig) async throws -> [String]
  {
    provider.presetModels.map(\.id)
  }

  /// 返回离线成功连接结果。
  func testConnection(
    for provider: AIProviderKind,
    config: AIProviderConfig
  ) async -> AIConnectionTestResult {
    AIConnectionTestResult(
      provider: provider,
      modelID: config.selectedModel(for: provider),
      succeeded: true,
      latencyMillis: 11,
      message: "OK",
      testedAtEpochSecs: 1_775_000_000
    )
  }
}

/// 覆盖空间透镜节点、待清理清单与文件粉碎机 AI 复核集成的单元测试套件。
@Suite("FeatureSpaceLens AI Review Unit Tests")
@MainActor
struct SpaceLensAIReviewUnitTests {
  /// 构造注入指定测试桩的已配置主线程 AI 复核协调器。
  private static func makeCoordinator(
    verdictsByItemID: [String: AIReviewVerdictKind]
  ) -> AIReviewCoordinator {
    let credStore = InMemoryAICredentialStore(apiKeys: [
      .openAIAPI: AIAPIKeyCredential(
        apiKey: "sk-test-spacelens-123456",
        updatedAtEpochSecs: 1_775_000_000
      )
    ])
    return AIReviewCoordinator(
      configStore: InMemoryAIProviderConfigStore(),
      credentialStore: credStore,
      codexOAuthClient: OpenAICodexOAuthClient(credentialStore: credStore),
      service: SpaceLensStubAIReviewService(verdictsByItemID: verdictsByItemID),
      mutationBus: WorkspaceMutationBus()
    )
  }

  /// 验证空间透镜节点与待清理队列共享规范路径 ID，文件粉碎机使用独立前缀并严格仅传元数据。
  @Test("Node, clean queue, and shredder inputs map metadata with isolated shred namespace")
  func nodeQueueAndShredderInputMapping() throws {
    let node = SpaceLensNode(
      id: "node-1",
      name: "DerivedData",
      path: "/Users/alice/Library/Developer/Xcode/DerivedData/",
      kind: .directory,
      sizeBytes: 12_000_000_000,
      itemCount: 4_200,
      shareOfParent: 0.42,
      isProtected: false,
      isRestricted: false,
      hasChildren: true
    )
    let queueItem = SpaceLensQueueItem(
      name: "DerivedData",
      path: "/Users/alice/Library/Developer/Xcode/DerivedData",
      parentPath: "/Users/alice/Library/Developer/Xcode",
      kind: .directory,
      sizeBytes: 12_000_000_000,
      itemCount: 4_200
    )
    let shredTarget = ShredTargetInspection(
      path: "/Users/alice/Library/Developer/Xcode/DerivedData",
      name: "DerivedData",
      kind: .directory,
      sizeBytes: 12_000_000_000,
      itemCount: 4_200,
      isUserImmutable: true,
      occupyingProcesses: ["Xcode"],
      safety: .allowed
    )

    let nodeInput = SpaceLensAIReviewSupport.makeNodeInput(node)
    let queueInput = SpaceLensAIReviewSupport.makeQueueItemInput(queueItem)
    let shredInput = SpaceLensAIReviewSupport.makeShredTargetInput(shredTarget)

    #expect(nodeInput.id == queueInput.id)
    #expect(shredInput.id != nodeInput.id)
    #expect(shredInput.id.hasPrefix("shred:"))
    #expect(nodeInput.metadata["shareOfParent"] == "42.0%")
    #expect(shredInput.metadata["isUserImmutable"] == "true")
    #expect(shredInput.metadata["occupyingProcesses"] == "Xcode")
    #expect(shredInput.metadata["irreversibleAction"] == "shred")
    #expect(nodeInput.thumbnailJPEGData == nil)
    #expect(shredInput.thumbnailJPEGData == nil)

    let json = try AIReviewPromptBuilder.userPromptJSON(
      domain: .spaceLens,
      items: [nodeInput, shredInput],
      homeDirectoryPath: "/Users/alice"
    )
    #expect(!json.contains("/Users/alice"))
    #expect(json.contains("~/Library/Developer/Xcode/DerivedData"))
  }

  /// 验证待清理队列高风险警示计数准确传播保留/可疑结论且绝不自动执行移入废纸篓或粉碎。
  @Test("Clean queue warning count propagates Keep and Suspicious verdicts without auto-executing")
  func queueWarningPropagationAndAdvisoryOnlySafety() async {
    let cacheItem = SpaceLensQueueItem(
      name: "Caches",
      path: "/Users/alice/Library/Caches/com.example.tmp",
      kind: .directory,
      sizeBytes: 500_000_000
    )
    let docsItem = SpaceLensQueueItem(
      name: "TaxRecords2026",
      path: "/Users/alice/Documents/TaxRecords2026",
      kind: .directory,
      sizeBytes: 80_000_000
    )
    let suspiciousItem = SpaceLensQueueItem(
      name: "UnknownBin",
      path: "/Users/alice/Downloads/UnknownBin",
      kind: .file,
      sizeBytes: 2_000_000
    )

    let items = [cacheItem, docsItem, suspiciousItem]
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let spaceStore = SpaceLensStore(
      engine: engine, initialQueue: items, mutationBus: WorkspaceMutationBus())
    let shredTarget = ShredTargetInspection(
      path: docsItem.path,
      name: docsItem.name,
      kind: .directory,
      sizeBytes: docsItem.sizeBytes,
      safety: .allowed
    )
    let shredStore = ShredderStore(
      engine: engine, initialTargets: [shredTarget], mutationBus: WorkspaceMutationBus())

    let coordinator = Self.makeCoordinator(verdictsByItemID: [
      SpaceLensAIReviewSupport.queueItemID(for: cacheItem): .safeToProceed,
      SpaceLensAIReviewSupport.queueItemID(for: docsItem): .recommendKeep,
      SpaceLensAIReviewSupport.queueItemID(for: suspiciousItem): .suspicious,
      SpaceLensAIReviewSupport.shredTargetItemID(for: shredTarget): .recommendKeep,
    ])

    let queueInputs = items.map(SpaceLensAIReviewSupport.makeQueueItemInput(_:))
    let shredInputs = [SpaceLensAIReviewSupport.makeShredTargetInput(shredTarget)]
    _ = await coordinator.review(domain: .spaceLens, items: queueInputs + shredInputs)

    let warningCount = SpaceLensAIReviewSupport.queueWarningCount(
      for: spaceStore.cleanQueue,
      coordinator: coordinator
    )
    #expect(warningCount == 2)

    let counts = SpaceLensAIReviewSupport.batchCounts(
      for: items.map(SpaceLensAIReviewSupport.queueItemID(for:)),
      coordinator: coordinator
    )
    #expect(counts.safe == 1)
    #expect(counts.keep == 1)
    #expect(counts.suspicious == 1)
    #expect(counts.total == 3)

    #expect(spaceStore.cleanQueue.count == 3)
    #expect(!spaceStore.isMovingToTrash)
    #expect(shredStore.targets.count == 1)
    #expect(!shredStore.isShredding)
    #expect(shredStore.lastOutcome == nil)
  }

  /// 验证离线模拟复核能将受保护目录识别为建议保留且未配置时触发快捷配置。
  @Test("Mock review flags protected node as keep and unconfigured triggers quick setup")
  func mockReviewProtectedNodeAndUnconfiguredFallback() async throws {
    let protectedNode = SpaceLensNode(
      id: "sys-1",
      name: "System",
      path: "/System/Library",
      kind: .directory,
      sizeBytes: 25_000_000_000,
      isProtected: true,
      protectionReason: "SIP protected"
    )
    let configured = AIReviewCoordinator.makeMock(configured: true)
    let result = try #require(
      await configured.review(
        domain: .spaceLens,
        items: [SpaceLensAIReviewSupport.makeNodeInput(protectedNode)]
      )
    )
    #expect(result.verdicts.first?.verdict == .recommendKeep)

    let unconfigured = AIReviewCoordinator.makeMock(configured: false)
    var openedQuickSetup = false
    let actions = AIConfigActions(
      openModelConfig: {},
      openQuickSetup: { openedQuickSetup = true }
    )
    SpaceLensAIReviewSupport.triggerReview(
      coordinator: unconfigured,
      configActions: actions,
      items: [SpaceLensAIReviewSupport.makeNodeInput(protectedNode)]
    )
    #expect(openedQuickSetup)
  }
}
