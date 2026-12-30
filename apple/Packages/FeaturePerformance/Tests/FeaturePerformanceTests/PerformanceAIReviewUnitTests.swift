// 验证性能治理工作区启动项、进程与维护任务 AI 复核映射、分节统计及免提权安全勾选约束。

import Foundation
import OhMyMacCore
import Testing

@testable import FeaturePerformance

/// 性能治理单测用可编程 AI 复核桩，按条目 ID 精确返回受控结论等级。
private final class PerformanceStubAIReviewService: AIReviewServicing, Sendable {
  private let verdictsByItemID: [String: AIReviewVerdictKind]

  /// 初始化按条目 ID 返回预设结论的离线测试桩。
  init(verdictsByItemID: [String: AIReviewVerdictKind]) {
    self.verdictsByItemID = verdictsByItemID
  }

  /// 返回确定性批量复核结果且不发起任何网络或系统调用。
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
        confidence: 0.91,
        summary: "Advisory for \(item.title)",
        rationale: "Evaluated metadata for \(item.id)",
        suggestedAction: "Manual confirmation required",
        provider: config.activeProvider,
        modelID: config.selectedModel(for: config.activeProvider),
        reviewedAtEpochSecs: 1_775_000_000
      )
    }
    return AIReviewBatchResult(
      domain: domain,
      verdicts: verdicts,
      batchSummary: "Reviewed \(verdicts.count) performance items",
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

  /// 返回成功连接测试结果。
  func testConnection(
    for provider: AIProviderKind,
    config: AIProviderConfig
  ) async -> AIConnectionTestResult {
    AIConnectionTestResult(
      provider: provider,
      modelID: config.selectedModel(for: provider),
      succeeded: true,
      latencyMillis: 12,
      message: "OK",
      testedAtEpochSecs: 1_775_000_000
    )
  }
}

/// 覆盖启动项、资源大户进程与维护任务 AI 复核集成的单元测试套件。
@Suite("FeaturePerformance AI Review Unit Tests")
@MainActor
struct PerformanceAIReviewUnitTests {
  /// 构造使用确定性测试桩的已配置 AI 复核协调器。
  private static func makeCoordinator(
    verdictsByItemID: [String: AIReviewVerdictKind]
  ) -> AIReviewCoordinator {
    let credStore = InMemoryAICredentialStore(apiKeys: [
      .openAIAPI: AIAPIKeyCredential(
        apiKey: "sk-test-performance-123456",
        updatedAtEpochSecs: 1_775_000_000
      )
    ])
    return AIReviewCoordinator(
      configStore: InMemoryAIProviderConfigStore(),
      credentialStore: credStore,
      codexOAuthClient: OpenAICodexOAuthClient(credentialStore: credStore),
      service: PerformanceStubAIReviewService(verdictsByItemID: verdictsByItemID),
      mutationBus: WorkspaceMutationBus()
    )
  }

  /// 验证启动项、实时进程与维护任务输入映射包含关键元数据且通过离线模拟复核。
  @Test("Startup items, processes, and maintenance tasks map metadata and run mock review")
  func startupProcessAndMaintenanceInputMappingAndMockReview() async throws {
    let orphanStartup = GlobalStartupItem(
      id: "agent-1",
      label: "com.oldvendor.updater",
      displayName: "Old Vendor Updater",
      kind: .userLaunchAgent,
      plistPath: "/Users/alice/Library/LaunchAgents/com.oldvendor.updater.plist",
      programPath: "/Applications/OldVendor.app/Contents/MacOS/Updater",
      hostAppName: "OldVendor",
      hostBundleID: "com.oldvendor.app",
      isEnabled: true,
      isRunning: false,
      isOrphaned: true,
      isAppleSystem: false,
      requiresAdmin: false,
      canToggleDirectly: true,
      canRemoveToTrash: true,
      statusNote: "Host bundle missing"
    )
    let startupInput = PerformanceAIReviewSupport.makeStartupItemInput(orphanStartup)
    #expect(startupInput.id == "startup:agent-1")
    #expect(startupInput.metadata["label"] == "com.oldvendor.updater")
    #expect(startupInput.metadata["isOrphaned"] == "true")
    #expect(startupInput.metadata["hostBundleID"] == "com.oldvendor.app")
    #expect(startupInput.thumbnailJPEGData == nil)

    let process = ProcessSample(
      pid: 4242,
      ppid: 1,
      name: "WindowServer",
      executablePath: "/System/Library/PrivateFrameworks/SkyLight.framework/WindowServer",
      bundleID: "com.apple.WindowServer",
      userName: "_windowserver",
      cpuPercentTenths: 452,
      memoryBytes: 600_000_000,
      cpuTimeSecs: 900,
      isSystemProtected: true,
      isSelfProcess: false,
      isGuiApp: false,
      protectionReason: "Core macOS display compositor",
      isHung: false
    )
    let processInput = PerformanceAIReviewSupport.makeProcessInput(process)
    #expect(processInput.id == "process:4242:WindowServer")
    #expect(processInput.metadata["cpuPercent"] == "45.2%")
    #expect(processInput.metadata["isSystemProtected"] == "true")
    #expect(processInput.metadata["userName"] == "_windowserver")

    let task = MaintenanceTaskDescriptor(
      id: .flushDnsCache,
      title: "Flush DNS Cache",
      summary: "Clears local DNS resolver cache",
      risk: .safe,
      requiresAdmin: false,
      supportsVolumeSelection: false,
      recommendedSelected: true
    )
    let taskInput = PerformanceAIReviewSupport.makeMaintenanceTaskInput(task)
    #expect(taskInput.id == "maintenance:flush_dns_cache")
    #expect(taskInput.metadata["risk"] == "safe")

    let coordinator = AIReviewCoordinator.makeMock(configured: true)
    let batch = try #require(
      await coordinator.review(
        domain: .performanceStartupAndProcesses,
        items: [startupInput, processInput, taskInput]
      )
    )
    #expect(batch.verdicts.count == 3)
    #expect(
      coordinator.verdict(
        for: PerformanceAIReviewSupport.startupItemID(for: orphanStartup),
        in: .performanceStartupAndProcesses
      )?.verdict == .safeToProceed
    )
    #expect(
      coordinator.verdict(
        for: PerformanceAIReviewSupport.processItemID(for: process),
        in: .performanceStartupAndProcesses
      )?.verdict == .recommendKeep
    )
    #expect(
      coordinator.verdict(
        for: PerformanceAIReviewSupport.maintenanceTaskItemID(for: task),
        in: .performanceStartupAndProcesses
      )?.verdict == .safeToProceed
    )

    let startupCounts = PerformanceAIReviewSupport.batchCounts(
      for: [startupInput.id],
      coordinator: coordinator
    )
    #expect(startupCounts.total == 1)
    #expect(startupCounts.safe == 1)
    #expect(startupCounts.keep == 0)
  }

  /// 验证维护任务按 AI 安全建议勾选严格遵守免提权与安全分级守卫且绝不自动执行维护或终止进程。
  @Test("Maintenance AI safe-selection respects admin and risk guards and never auto-executes")
  func maintenanceSafeSelectionRespectsAdminAndRiskGuards() async {
    let safeTask = MaintenanceTaskDescriptor(
      id: .freeUpRam,
      title: "Free Up RAM",
      summary: "Purge inactive memory caches",
      risk: .safe,
      requiresAdmin: false,
      supportsVolumeSelection: false,
      recommendedSelected: true
    )
    let adminTask = MaintenanceTaskDescriptor(
      id: .reindexSpotlight,
      title: "Reindex Spotlight",
      summary: "Rebuild Spotlight index with admin privilege",
      risk: .requiresAdmin,
      requiresAdmin: true,
      supportsVolumeSelection: true,
      recommendedSelected: false,
      privilegeNote: "Requires administrator approval"
    )
    let cautionTask = MaintenanceTaskDescriptor(
      id: .speedUpMail,
      title: "Speed Up Mail",
      summary: "Vacuum Mail envelope index",
      risk: .safe,
      requiresAdmin: false,
      supportsVolumeSelection: false,
      recommendedSelected: false
    )
    let overview = MaintenanceOverview(tasks: [safeTask, adminTask, cautionTask])
    let startup = GlobalStartupItem(
      id: "st-keep",
      label: "com.vendor.sync",
      displayName: "Vendor Sync",
      kind: .userLaunchAgent,
      isEnabled: true,
      isRunning: true
    )
    let proc = ProcessSample(
      pid: 777,
      ppid: 1,
      name: "HeavyWorker",
      userName: "alice",
      cpuPercentTenths: 950,
      memoryBytes: 2_000_000_000,
      cpuTimeSecs: 120,
      isHung: true
    )
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = PerformanceStore(
      engine: engine,
      initialOverview: overview,
      initialStartupInventory: GlobalStartupInventory(backgroundItems: [startup]),
      initialProcessSnapshot: ProcessSnapshot(processes: [proc], totalProcessCount: 1),
      mutationBus: WorkspaceMutationBus()
    )

    let coordinator = Self.makeCoordinator(verdictsByItemID: [
      PerformanceAIReviewSupport.maintenanceTaskItemID(for: safeTask): .safeToProceed,
      PerformanceAIReviewSupport.maintenanceTaskItemID(for: adminTask): .safeToProceed,
      PerformanceAIReviewSupport.maintenanceTaskItemID(for: cautionTask): .reviewCarefully,
      PerformanceAIReviewSupport.startupItemID(for: startup): .safeToProceed,
      PerformanceAIReviewSupport.processItemID(for: proc): .safeToProceed,
    ])
    let allInputs = [
      PerformanceAIReviewSupport.makeMaintenanceTaskInput(safeTask),
      PerformanceAIReviewSupport.makeMaintenanceTaskInput(adminTask),
      PerformanceAIReviewSupport.makeMaintenanceTaskInput(cautionTask),
      PerformanceAIReviewSupport.makeStartupItemInput(startup),
      PerformanceAIReviewSupport.makeProcessInput(proc),
    ]
    _ = await coordinator.review(domain: .performanceStartupAndProcesses, items: allInputs)

    PerformanceAIReviewSupport.applyAISafeMaintenanceSelection(
      to: store,
      coordinator: coordinator
    )

    #expect(store.selectedTaskIDs == [.freeUpRam])
    #expect(!store.selectedTaskIDs.contains(.reindexSpotlight))
    #expect(!store.selectedTaskIDs.contains(.speedUpMail))
    #expect(!store.isRunning)
    #expect(store.lastReport == nil)
    #expect(store.startupInventory.backgroundItems.first?.isEnabled == true)
    #expect(store.pendingQuitRequest == nil)
  }

  /// 验证未配置 AI 模型时性能治理复核入口自动调用快捷接入弹窗而不静默失败。
  @Test("Unconfigured coordinator invokes quick setup callback for performance review")
  func unconfiguredCoordinatorOpensQuickSetup() {
    let coordinator = AIReviewCoordinator.makeMock(configured: false)
    var setupCount = 0
    let actions = AIConfigActions(
      openModelConfig: {},
      openQuickSetup: { setupCount += 1 }
    )
    let task = MaintenanceTaskDescriptor(
      id: .freeUpRam,
      title: "Free Up RAM",
      summary: "Purge inactive caches",
      risk: .safe,
      requiresAdmin: false,
      supportsVolumeSelection: false,
      recommendedSelected: true
    )
    PerformanceAIReviewSupport.triggerReview(
      coordinator: coordinator,
      configActions: actions,
      items: [PerformanceAIReviewSupport.makeMaintenanceTaskInput(task)]
    )
    #expect(setupCount == 1)
  }

  /// 验证当前登录用户名在进程 AI 输入构造时被脱敏为占位标识，同时保留系统守护账号。
  @Test("makeProcessInput scrubs current login username while preserving system daemons")
  func makeProcessInputScrubsCurrentLoginUserName() {
    let userProcess = ProcessSample(
      pid: 9001,
      ppid: 1,
      name: "HelperAgent",
      userName: "secretuser",
      cpuPercentTenths: 50,
      memoryBytes: 12_000_000,
      cpuTimeSecs: 10
    )
    let scrubbed = PerformanceAIReviewSupport.makeProcessInput(
      userProcess,
      currentUserName: "secretuser"
    )
    #expect(scrubbed.metadata["userName"] == "current_user")
    #expect(!scrubbed.subtitle.contains("secretuser"))
  }
}
