// 覆盖 AIModelsDashboardView 认证错误横幅关闭、清除复核结果联动禁用与自定义 Base URL 提交防抖回归测试。

import Foundation
import OhMyMacCore
import Testing

@testable import OhMyMacShell

/// 模拟连通性测试失败的 AI 复核服务测试桩，用于产生可复现的 authErrorMessage。
private final class FailingAuthAIReviewService: AIReviewServicing, Sendable {
  /// 返回空复核结果。
  func review(
    domain: AIReviewDomain,
    items: [AIReviewItemInput],
    config: AIProviderConfig,
    contextHint: String?
  ) async throws -> AIReviewBatchResult {
    AIReviewBatchResult(
      domain: domain,
      verdicts: [],
      batchSummary: nil,
      provider: config.activeProvider,
      modelID: config.selectedModel(for: config.activeProvider),
      usedThumbnails: false,
      reviewedAtEpochSecs: 1_771_200_000
    )
  }

  /// 返回预设模型列表。
  func fetchModels(for provider: AIProviderKind, config: AIProviderConfig) async throws -> [String]
  {
    provider.presetModels.map(\.id)
  }

  /// 始终返回认证失败的连接测试结果。
  func testConnection(
    for provider: AIProviderKind,
    config: AIProviderConfig
  ) async -> AIConnectionTestResult {
    AIConnectionTestResult(
      provider: provider,
      modelID: config.selectedModel(for: provider),
      succeeded: false,
      latencyMillis: 15,
      message: "Invalid API key",
      testedAtEpochSecs: 1_771_200_000
    )
  }
}

/// 覆盖 AIModelsDashboardView 通知横幅关闭、清除结果状态一致与 Base URL 提交行为的单元测试套件。
@Suite("AIModelsDashboardRegressionTests", .serialized)
@MainActor
struct AIModelsDashboardRegressionTests {
  /// 验证点击关闭提示可清除协调器 authErrorMessage，清除结果同时清空历史会话，且 Base URL 仅在显式提交时规整落盘。
  @Test(
    "AIModelsDashboardView dismisses authError, clears all review history, and commits baseURL cleanly"
  )
  func dashboardDismissBannerClearHistoryAndBaseURLCommit() async {
    let credStore = InMemoryAICredentialStore(apiKeys: [
      .openAIAPI: AIAPIKeyCredential(
        apiKey: "sk-proj-shellregression1234",
        updatedAtEpochSecs: 1_771_200_000
      )
    ])
    let coordinator = AIReviewCoordinator(
      configStore: InMemoryAIProviderConfigStore(),
      credentialStore: credStore,
      codexOAuthClient: OpenAICodexOAuthClient(credentialStore: credStore),
      service: FailingAuthAIReviewService(),
      mutationBus: WorkspaceMutationBus()
    )

    _ = await coordinator.testConnection(for: .openAIAPI)
    #expect(coordinator.authErrorMessage == "Invalid API key")

    let view = AIModelsDashboardView(coordinator: coordinator)
    view.dismissNoticeBanner()
    #expect(coordinator.authErrorMessage == nil)

    let mockCoordinator = AIReviewCoordinator.makeMock(
      configured: true,
      mutationBus: WorkspaceMutationBus()
    )
    _ = await mockCoordinator.review(
      domain: .deepCleanup,
      items: [AIReviewItemInput(id: "shell-c1", title: "DerivedData Cache")]
    )
    #expect(mockCoordinator.hasClearableReviewState)
    #expect(!mockCoordinator.recentSessions.isEmpty)
    mockCoordinator.clearAllReviewHistory()
    #expect(!mockCoordinator.hasClearableReviewState)
    #expect(mockCoordinator.verdictsByKey.isEmpty)
    #expect(mockCoordinator.recentSessions.isEmpty)

    let originalURL = mockCoordinator.config.openAIAPIBaseURL
    #expect(originalURL == AIProviderConfig.defaultOpenAIAPIBaseURL)
    let dashboard = AIModelsDashboardView(coordinator: mockCoordinator)
    dashboard.commitBaseURLIfChanged()
    #expect(mockCoordinator.config.openAIAPIBaseURL == originalURL)

    mockCoordinator.updateConfig { $0.openAIAPIBaseURL = "  https://proxy.example.com///  " }
    #expect(mockCoordinator.config.openAIAPIBaseURL == "https://proxy.example.com")
  }
}
