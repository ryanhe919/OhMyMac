// 覆盖 AIReviewCoordinator 的跨模块总线缓存失效、配置变更失效、并发引用计数、子作用域隔离与历史清空回归测试。

import Foundation
import Testing

@testable import OhMyMacCore

/// 通过可控挂起门控驱动两条并发 AI 复核任务按指定顺序完结的测试服务桩。
private actor GatedAIReviewServiceActor {
  private var startedWaiters: [Int: CheckedContinuation<Void, Never>] = [:]
  private var releaseContinuations: [Int: CheckedContinuation<Void, Never>] = [:]
  private var startedCalls: Set<Int> = []
  private var preReleasedCalls: Set<Int> = []
  private var callCount = 0

  /// 挂起第 N 次复核调用直至测试显式放行。
  func waitForRelease() async -> Int {
    callCount += 1
    let idx = callCount
    startedCalls.insert(idx)
    if let waiter = startedWaiters.removeValue(forKey: idx) {
      waiter.resume()
    }
    if preReleasedCalls.remove(idx) == nil {
      await withCheckedContinuation { cont in
        releaseContinuations[idx] = cont
      }
    }
    return idx
  }

  /// 等待第 N 次复核调用进入执行态。
  func awaitCallStarted(_ idx: Int) async {
    if startedCalls.contains(idx) { return }
    await withCheckedContinuation { cont in
      startedWaiters[idx] = cont
    }
  }

  /// 放行第 N 次复核调用以完成返回。
  func releaseCall(_ idx: Int) {
    if let cont = releaseContinuations.removeValue(forKey: idx) {
      cont.resume()
    } else {
      preReleasedCalls.insert(idx)
    }
  }
}

/// 委托 GatedAIReviewServiceActor 控制并发复核完成顺序的测试 AI 复核服务实现。
private final class GatedAIReviewService: AIReviewServicing, Sendable {
  let gate = GatedAIReviewServiceActor()

  /// 挂起当前复核批次并在放行后返回确定性结论集合。
  func review(
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    config: AIProviderConfig,
    contextHint: String?
  ) async throws -> AIReviewBatchResult {
    let idx = await gate.waitForRelease()
    let verdicts = items.map { item in
      AIReviewVerdict(
        itemID: item.id,
        verdict: .safeToProceed,
        confidence: 0.92,
        summary: "ok-\(idx)",
        rationale: "gated",
        suggestedAction: "Trash",
        provider: config.activeProvider,
        modelID: config.selectedModel(for: config.activeProvider),
        reviewedAtEpochSecs: 1_770_000_000 + Int64(idx)
      )
    }
    return AIReviewBatchResult(
      domain: domain,
      verdicts: verdicts,
      batchSummary: "batch-\(idx)",
      provider: config.activeProvider,
      modelID: config.selectedModel(for: config.activeProvider),
      usedThumbnails: false,
      reviewedAtEpochSecs: 1_770_000_000 + Int64(idx)
    )
  }

  /// 返回预设模型列表。
  func fetchModels(for provider: AIProviderKind, config: AIProviderConfig) async throws -> [String]
  {
    provider.presetModels.map(\.id)
  }

  /// 返回可控失败或成功的连通性测试结果。
  func testConnection(
    for provider: AIProviderKind,
    config: AIProviderConfig
  ) async -> AIConnectionTestResult {
    AIConnectionTestResult(
      provider: provider,
      modelID: config.selectedModel(for: provider),
      succeeded: false,
      latencyMillis: 10,
      message: "simulated auth failure",
      testedAtEpochSecs: 1_770_000_000
    )
  }
}

/// 覆盖 AIReviewCoordinator 跨模块同步、配置失效、并发引用计数与子作用域隔离的回归测试套件。
@Suite("AIReviewCoordinatorRegressionTests", .serialized)
@MainActor
struct AIReviewCoordinatorRegressionTests {
  /// 验证跨模块文件删除、驱逐、卸载、权限、忽略规则与外置卷弹出等事件精准裁剪或失效受影响域缓存。
  @Test("WorkspaceMutationBus events prune and invalidate stale AI verdicts and batch summaries")
  func workspaceMutationBusInvalidatesAffectedDomains() async {
    let bus = WorkspaceMutationBus()
    let coordinator = AIReviewCoordinator.makeMock(configured: true, mutationBus: bus)

    _ = await coordinator.review(
      domain: .deepCleanup,
      items: [
        AIReviewItemInput(id: "c1", title: "Cache A", path: "/tmp/caches/a"),
        AIReviewItemInput(id: "c2", title: "Cache B", path: "/tmp/caches/b"),
      ]
    )
    _ = await coordinator.review(
      domain: .smartCareSummary,
      items: [AIReviewItemInput(id: "sc-1", title: "Smart Care Card")]
    )
    _ = await coordinator.review(
      domain: .protectionPermissions,
      items: [AIReviewItemInput(id: "tcc-1", title: "Camera Permission")]
    )
    #expect(coordinator.batchSummary(for: .deepCleanup) != nil)
    #expect(coordinator.verdict(for: "sc-1", in: .smartCareSummary) != nil)

    bus.publish(
      .filesRemoved(
        source: .deepCleanup,
        itemIDs: ["c1"],
        paths: ["/tmp/caches/a"],
        movedToTrash: true
      )
    )
    #expect(coordinator.verdict(for: "c1", in: .deepCleanup) == nil)
    #expect(coordinator.verdict(for: "c2", in: .deepCleanup) != nil)
    #expect(coordinator.batchSummary(for: .deepCleanup) == nil)
    #expect(coordinator.verdict(for: "sc-1", in: .smartCareSummary) == nil)
    #expect(coordinator.verdict(for: "tcc-1", in: .protectionPermissions) != nil)

    bus.publish(.tccPermissionsChanged(source: .protection, bundleID: "com.example.cam"))
    #expect(coordinator.verdict(for: "tcc-1", in: .protectionPermissions) == nil)

    _ = await coordinator.review(
      domain: .cloudAndEmail,
      items: [AIReviewItemInput(id: "r1", title: "Remote.pdf")],
      scopeKey: "remoteCloud"
    )
    _ = await coordinator.review(
      domain: .cloudAndEmail,
      items: [AIReviewItemInput(id: "m1", title: "Newsletter")],
      scopeKey: "mail"
    )
    bus.publish(.remoteCloudChanged(source: .cloud, provider: .googleDrive, trashedCount: 1))
    #expect(coordinator.verdict(for: "r1", in: .cloudAndEmail, scopeKey: "remoteCloud") == nil)
    #expect(coordinator.verdict(for: "m1", in: .cloudAndEmail, scopeKey: "mail") != nil)

    _ = await coordinator.review(
      domain: .spaceLens,
      items: [AIReviewItemInput(id: "vol-1", title: "Movies", path: "/Volumes/StudioSSD/Movies")]
    )
    bus.publish(.volumeEjected(source: .menuBar, mountPaths: ["/Volumes/StudioSSD"]))
    #expect(coordinator.verdict(for: "vol-1", in: .spaceLens) == nil)

    _ = await coordinator.review(
      domain: .deepCleanup,
      items: [AIReviewItemInput(id: "ign-1", title: "Log", path: "/tmp/ignored/app.log")]
    )
    bus.publish(
      .ignoreRulesUpdated(
        source: .settings,
        scope: .cleanup,
        addedTargets: ["/tmp/ignored/app.log"],
        removedTargets: []
      )
    )
    #expect(coordinator.verdict(for: "ign-1", in: .deepCleanup) == nil)

    _ = await coordinator.review(
      domain: .performanceStartupAndProcesses,
      items: [AIReviewItemInput(id: "proc-1", title: "HeavyApp")]
    )
    bus.publish(
      .processTerminated(
        source: .performance,
        pid: 888,
        bundleID: "com.test.heavy",
        processName: "HeavyApp"
      )
    )
    #expect(coordinator.verdict(for: "proc-1", in: .performanceStartupAndProcesses) == nil)
  }

  /// 验证切换输出语言、激活提供商或激活模型时自动失效旧结论，但修改非激活模型或批大小时保留缓存。
  @Test("updateConfig invalidates cached verdicts on language, active provider, or model changes")
  func updateConfigInvalidatesOnLanguageProviderOrActiveModelChange() async {
    let coordinator = AIReviewCoordinator.makeMock(
      configured: true,
      mutationBus: WorkspaceMutationBus()
    )
    let item = AIReviewItemInput(id: "cache-lang", title: "DerivedData Cache")

    _ = await coordinator.review(domain: .deepCleanup, items: [item])
    #expect(coordinator.verdict(for: "cache-lang", in: .deepCleanup) != nil)

    coordinator.updateConfig {
      $0.maxBatchSize = 20
      $0.googleAIStudioModel = "gemini-2.5-pro"
    }
    #expect(coordinator.verdict(for: "cache-lang", in: .deepCleanup) != nil)

    coordinator.updateConfig { $0.responseLanguageMode = .english }
    #expect(coordinator.verdict(for: "cache-lang", in: .deepCleanup) == nil)
    #expect(coordinator.domainBatchSummaries[.deepCleanup] == nil)

    _ = await coordinator.review(domain: .deepCleanup, items: [item])
    coordinator.updateConfig { $0.openAIAPIModel = "gpt-5.4" }
    #expect(coordinator.verdict(for: "cache-lang", in: .deepCleanup) == nil)

    _ = await coordinator.review(domain: .deepCleanup, items: [item])
    coordinator.updateConfig { $0.activeProvider = .googleAIStudio }
    #expect(coordinator.verdict(for: "cache-lang", in: .deepCleanup) == nil)
  }

  /// 验证同域并发复核采用引用计数跟踪，首个完成不提前清除加载态，并验证隔离子作用域与历史全清空能力。
  @Test(
    "Concurrent reviews use reference counts, sub-scopes stay isolated, and clearAll clears all")
  func concurrentReviewRefCountingSubScopesAndClearHelpers() async {
    let credStore = InMemoryAICredentialStore(apiKeys: [
      .openAIAPI: AIAPIKeyCredential(
        apiKey: "sk-proj-concurrenttest1234",
        updatedAtEpochSecs: 1_770_000_000
      )
    ])
    let gatedService = GatedAIReviewService()
    let coordinator = AIReviewCoordinator(
      configStore: InMemoryAIProviderConfigStore(),
      credentialStore: credStore,
      codexOAuthClient: OpenAICodexOAuthClient(credentialStore: credStore),
      service: gatedService,
      mutationBus: WorkspaceMutationBus()
    )

    let taskA = Task {
      await coordinator.review(
        domain: .deepCleanup,
        items: [AIReviewItemInput(id: "item-a", title: "Cache A")]
      )
    }
    await gatedService.gate.awaitCallStarted(1)
    let taskB = Task {
      await coordinator.review(
        domain: .deepCleanup,
        items: [AIReviewItemInput(id: "item-b", title: "Cache B")]
      )
    }
    await gatedService.gate.awaitCallStarted(2)
    #expect(coordinator.isReviewing(domain: .deepCleanup))
    #expect(coordinator.activeReviewDomains.contains(.deepCleanup))

    await gatedService.gate.releaseCall(1)
    _ = await taskA.value
    #expect(coordinator.isReviewing(domain: .deepCleanup))
    #expect(coordinator.activeReviewDomains.contains(.deepCleanup))

    await gatedService.gate.releaseCall(2)
    _ = await taskB.value
    #expect(!coordinator.isReviewing(domain: .deepCleanup))
    #expect(!coordinator.activeReviewDomains.contains(.deepCleanup))

    let subTask = Task {
      await coordinator.review(
        domain: .cloudAndEmail,
        items: [AIReviewItemInput(id: "shared-id", title: "Remote File")],
        scopeKey: "remoteCloud"
      )
    }
    await gatedService.gate.awaitCallStarted(3)
    #expect(coordinator.isReviewing(domain: .cloudAndEmail, scopeKey: "remoteCloud"))
    #expect(!coordinator.isReviewing(domain: .cloudAndEmail, scopeKey: "mail"))
    await gatedService.gate.releaseCall(3)
    _ = await subTask.value

    let mailTask = Task {
      await coordinator.review(
        domain: .cloudAndEmail,
        items: [AIReviewItemInput(id: "shared-id", title: "Mail Item")],
        scopeKey: "mail"
      )
    }
    await gatedService.gate.awaitCallStarted(4)
    await gatedService.gate.releaseCall(4)
    _ = await mailTask.value

    #expect(coordinator.batchSummary(for: .cloudAndEmail, scopeKey: "remoteCloud") == "batch-3")
    #expect(coordinator.batchSummary(for: .cloudAndEmail, scopeKey: "mail") == "batch-4")
    #expect(
      coordinator.safeItemIDs(among: ["shared-id"], in: .cloudAndEmail, scopeKey: "remoteCloud")
        == Set(["shared-id"])
    )

    coordinator.clearVerdicts(in: .cloudAndEmail, scopeKey: "remoteCloud")
    #expect(
      coordinator.verdict(for: "shared-id", in: .cloudAndEmail, scopeKey: "remoteCloud") == nil)
    #expect(coordinator.batchSummary(for: .cloudAndEmail, scopeKey: "remoteCloud") == nil)
    #expect(coordinator.verdict(for: "shared-id", in: .cloudAndEmail, scopeKey: "mail") != nil)
    #expect(coordinator.batchSummary(for: .cloudAndEmail, scopeKey: "mail") == "batch-4")

    _ = await coordinator.testConnection(for: .openAIAPI)
    #expect(coordinator.authErrorMessage != nil)
    coordinator.clearAuthError()
    #expect(coordinator.authErrorMessage == nil)

    #expect(coordinator.hasClearableReviewState)
    #expect(!coordinator.recentSessions.isEmpty)
    coordinator.clearVerdicts()
    #expect(coordinator.verdictsByKey.isEmpty)
    #expect(coordinator.recentSessions.isEmpty)
    #expect(!coordinator.hasClearableReviewState)
  }
}
