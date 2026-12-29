// 验证智能养护模块跳过待复核项与高优先级建议的提取逻辑以及统一 AI 综合复核流程。

import Foundation
import OhMyMacCore
import OhMyMacUI
import Testing

@testable import FeatureSmartCare

/// 覆盖智能养护待复核项抽取、模块路由映射与离线 AI 综合审核的单元测试套件。
@MainActor
@Suite("Unit: FeatureSmartCare AI Review")
struct SmartCareAIReviewUnitTests {
  /// 构造包含安全一键项、待复核项、不可逆项、主副本及受保护项的清理样本数组。
  private func makeCleanupSampleItems() -> [CleanupItem] {
    [
      CleanupItem(
        id: "sc-safe-cache",
        category: .systemAndAppCaches,
        subcategory: "Cache",
        title: "App Cache",
        targetPath: "/Users/dev/Library/Caches/AppCache",
        resourceID: "sc-safe-cache",
        sizeBytes: 50_000_000,
        risk: .safe,
        action: .moveToTrash,
        recommendedSelected: true,
        reason: "Safe rebuildable cache"
      ),
      CleanupItem(
        id: "sc-review-large",
        category: .largeOldFiles,
        subcategory: "Video",
        title: "Conference.mov",
        targetPath: "/Users/dev/Movies/Conference.mov",
        resourceID: "sc-review-large",
        sizeBytes: 1_200_000_000,
        inactiveDays: 240,
        risk: .reviewRequired,
        action: .moveToTrash,
        recommendedSelected: false,
        reason: "Large inactive video"
      ),
      CleanupItem(
        id: "sc-docker-img",
        category: .dockerSlimming,
        subcategory: "Docker Image",
        title: "postgres:15-alpine",
        targetPath: "docker:image:postgres15",
        resourceID: "docker:image:postgres15",
        sizeBytes: 350_000_000,
        risk: .safe,
        action: .dockerImageRemove,
        recommendedSelected: false,
        reason: "Unused container image"
      ),
      CleanupItem(
        id: "sc-primary-dup",
        category: .duplicateFiles,
        subcategory: "Duplicate",
        title: "Contract.pdf",
        targetPath: "/Users/dev/Documents/Contract.pdf",
        resourceID: "sc-primary-dup",
        sizeBytes: 5_000_000,
        risk: .reviewRequired,
        action: .moveToTrash,
        recommendedSelected: false,
        reason: "Primary duplicate",
        groupID: "dup-1",
        isGroupPrimary: true
      ),
      CleanupItem(
        id: "sc-protected",
        category: .systemAndAppCaches,
        subcategory: "System",
        title: "SIP Core",
        targetPath: "/System/Library/CoreServices",
        resourceID: "sc-protected",
        sizeBytes: 100_000,
        risk: .protected,
        action: .advisoryOnly,
        recommendedSelected: false,
        reason: "System protected",
        protectionReason: "SIP protected"
      ),
    ]
  }

  /// 构造包含安全一键项、跳过待复核项与高/低优先级建议的智能养护测试报告。
  private func makeMixedReport() -> SmartCareReport {
    let cleanupReport = MockOhMyMacEngine.makeReport(
      items: makeCleanupSampleItems(),
      dockerRuntime: "OrbStack",
      dockerAvailable: true
    )
    let highRec = SmartCareRecommendation(
      id: "rec-high-malware",
      priority: .high,
      title: "Review unsigned startup item",
      detail: "An unsigned helper was detected in Login Items.",
      targetSection: "protection"
    )
    let lowRec = SmartCareRecommendation(
      id: "rec-low-tip",
      priority: .low,
      title: "Optional tidy tip",
      detail: "Consider sorting Desktop icons.",
      targetSection: "clutter"
    )
    return SmartCareReport(
      cards: [],
      healthScore: MacHealthScore(score: 78, grade: .good, summary: "Good with items to review"),
      totalReclaimableBytes: 1_600_000_000,
      safeReclaimableBytes: 50_000_000,
      totalIssueCount: 4,
      safeActionableItemIDs: ["sc-safe-cache"],
      cleanupReport: cleanupReport,
      recommendations: [highRec, lowRec]
    )
  }

  /// 验证仅提取跳过的待复核项、不可逆命令行项与高优先级建议，并排除一键安全项与主副本。
  @Test("Extracts skipped reviewRequired/irreversible items and high-priority recommendations only")
  func extractSkippedItemsAndHighPriorityRecommendations() {
    let report = makeMixedReport()
    let skipped = SmartCareAIReviewSupport.skippedReviewItems(from: report)
    #expect(Set(skipped.map(\.id)) == ["sc-review-large", "sc-docker-img"])

    let targets = SmartCareAIReviewSupport.reviewTargets(from: report)
    #expect(targets.count == 3)
    #expect(targets.map(\.id) == ["sc-review-large", "sc-docker-img", "rec::rec-high-malware"])

    let targetByID = Dictionary(uniqueKeysWithValues: targets.map { ($0.id, $0) })
    #expect(targetByID["sc-review-large"]?.targetSection == "clutter")
    #expect(targetByID["sc-docker-img"]?.targetSection == "deep_cleanup")
    #expect(targetByID["rec::rec-high-malware"]?.targetSection == "protection")
    #expect(targets.allSatisfy { $0.input.thumbnailJPEGData == nil })
  }

  /// 验证使用离线模拟协调器执行智能养护综合复核可缓存全部目标结论并统计分布。
  @Test("Mock summary review populates smartCareSummary verdicts and handles unconfigured state")
  func mockSummaryReviewAndUnconfiguredHandling() async {
    let report = makeMixedReport()
    let inputs = SmartCareAIReviewSupport.makeInputs(from: report)
    #expect(inputs.count == 3)

    let coordinator = AIReviewCoordinator.makeMock(
      configured: true,
      mutationBus: WorkspaceMutationBus()
    )
    let result = await coordinator.review(domain: .smartCareSummary, items: inputs)
    #expect(result != nil)
    #expect(result?.verdicts.count == 3)

    let cachedVerdicts = inputs.compactMap {
      coordinator.verdict(for: $0.id, in: .smartCareSummary)
    }
    let counts = SmartCareAIReviewSupport.tally(cachedVerdicts)
    #expect(counts.total == 3)
    #expect(coordinator.domainBatchSummaries[.smartCareSummary]?.isEmpty == false)

    let unconfigured = AIReviewCoordinator.makeMock(
      configured: false,
      mutationBus: WorkspaceMutationBus()
    )
    #expect(!unconfigured.isActiveProviderConfigured)
    let failed = await unconfigured.review(domain: .smartCareSummary, items: inputs)
    #expect(failed == nil)
    #expect(unconfigured.domainErrors[.smartCareSummary] != nil)
  }
}
