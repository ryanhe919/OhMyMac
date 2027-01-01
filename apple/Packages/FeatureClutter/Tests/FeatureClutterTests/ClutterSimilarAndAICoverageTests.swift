// 覆盖相似图片交互护栏、对比面板裁剪同步、扫描取消报错回滚以及杂乱整理 AI 复核映射与留一防线的单元测试。

import Foundation
import OhMyMacCore
import OhMyMacUI
import Testing

@testable import FeatureClutter

/// 覆盖相似图片选择边界、对比面板焦点同步、异步失败回滚与杂乱 AI 复核全量分支的单元测试套件。
@MainActor
@Suite("Coverage: FeatureClutter Similar Images & AI Review")
struct ClutterSimilarAndAICoverageTests {
  /// 构造包含三张相似照片（1 主图 + 2 冗余）的标准测试报告。
  private func makeThreePhotoReport() -> SimilarImagesReport {
    let p1 = SimilarPhotoItem(
      id: "cov:p1",
      path: "/Users/demo/Pictures/Burst/p1.jpg",
      fileName: "p1.jpg",
      sizeBytes: 5_000_000,
      width: 4000,
      height: 3000,
      sharpnessScore: 95.0,
      exifScore: 100,
      qualityScore: 98.0,
      isGroupPrimary: true,
      distanceFromPrimary: 0,
      format: "JPEG"
    )
    let p2 = SimilarPhotoItem(
      id: "cov:p2",
      path: "/Users/demo/Pictures/Burst/p2.jpg",
      fileName: "p2.jpg",
      sizeBytes: 4_500_000,
      width: 4000,
      height: 3000,
      sharpnessScore: 68.0,
      exifScore: 80,
      qualityScore: 72.0,
      isGroupPrimary: false,
      distanceFromPrimary: 0.11,
      format: "JPEG"
    )
    let p3 = SimilarPhotoItem(
      id: "cov:p3",
      path: "/Users/demo/Pictures/Burst/p3.jpg",
      fileName: "p3.jpg",
      sizeBytes: 4_200_000,
      width: 4000,
      height: 3000,
      sharpnessScore: 60.0,
      exifScore: 80,
      qualityScore: 65.0,
      isGroupPrimary: false,
      distanceFromPrimary: 0.18,
      format: "JPEG"
    )
    let group = SimilarPhotoGroup(
      id: "cov:group:burst",
      photos: [p1, p2, p3],
      primaryPhotoID: p1.id,
      reclaimableBytes: 8_700_000,
      averageSimilarity: 0.91
    )
    return SimilarImagesReport(
      scannedRoots: ["/Users/demo/Pictures"],
      totalImagesScanned: 3,
      groups: [group],
      totalReclaimableBytes: 8_700_000
    )
  }

  /// 验证相似图片选择反转、留一护栏截断、清空选择、对比面板候选自动顺延与焦点 Quick Look 负例拦截。
  @Test(
    "Similar images selection cap, comparison candidate advance, and missing-file Quick Look guard")
  func similarSelectionGuardComparisonAdvanceAndQuickLook() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let emptyStore = ClutterStore(engine: engine, mutationBus: WorkspaceMutationBus())
    #expect(emptyStore.totalSimilarRedundantCount == 0)
    #expect(!emptyStore.quickLookFocusedSimilarPhoto())

    let emptyTrash = await emptyStore.trashSelectedSimilarPhotos()
    #expect(emptyTrash.movedCount == 0 && emptyTrash.failedCount == 0)

    let report = makeThreePhotoReport()
    let store = ClutterStore(
      engine: engine,
      initialSimilarReport: report,
      initialTab: .similarImages,
      mutationBus: WorkspaceMutationBus(),
      trashExecutor: { _ in }
    )
    let group = try #require(store.filteredSimilarGroups.first)
    let p1 = group.photos[0]
    let p2 = group.photos[1]
    let p3 = group.photos[2]

    #expect(store.totalSimilarRedundantCount == 2)

    store.toggleSimilarPhotoSelection(p2, in: group)
    #expect(store.similarState.selectedPhotoIDs == [p2.id])
    #expect(store.canSelectSimilarPhoto(p2, in: group))
    store.toggleSimilarPhotoSelection(p2, in: group)
    #expect(store.similarState.selectedPhotoIDs.isEmpty)

    store.selectAllRedundantSimilarPhotos()
    #expect(store.similarState.selectedPhotoIDs == [p2.id, p3.id])
    store.clearSimilarPhotoSelection()
    #expect(store.similarState.selectedPhotoIDs.isEmpty)

    store.openSimilarComparison(groupID: "unknown-group-id")
    #expect(store.activeComparisonGroup == nil)

    store.openSimilarComparison(groupID: group.id)
    #expect(store.activeComparisonCandidate?.id == p2.id)
    #expect(store.similarState.focusedPhotoPath == p2.path)

    store.focusSimilarPhoto(p3)
    #expect(store.similarState.focusedPhotoPath == p3.path)
    #expect(!store.quickLookFocusedSimilarPhoto())

    store.toggleSimilarPhotoSelection(p2, in: group)
    let summary = await store.trashSelectedSimilarPhotos()
    #expect(summary.movedCount == 1)
    #expect(store.activeComparisonGroup?.id == group.id)
    #expect(store.activeComparisonCandidate?.id == p3.id)

    let primaryOnlyGroup = SimilarPhotoGroup(
      id: "cov:primary-only",
      photos: [p1],
      primaryPhotoID: p1.id,
      reclaimableBytes: 0,
      averageSimilarity: 1.0
    )
    let noPrimaryA = SimilarPhotoItem(
      id: "np:1",
      path: "/Users/demo/Pictures/NP/a.jpg",
      fileName: "a.jpg",
      sizeBytes: 1_000,
      width: 100,
      height: 100,
      isGroupPrimary: false,
      distanceFromPrimary: 0.1
    )
    let noPrimaryB = SimilarPhotoItem(
      id: "np:2",
      path: "/Users/demo/Pictures/NP/b.jpg",
      fileName: "b.jpg",
      sizeBytes: 1_000,
      width: 100,
      height: 100,
      isGroupPrimary: false,
      distanceFromPrimary: 0.1
    )
    let twoNonPrimaryGroup = SimilarPhotoGroup(
      id: "cov:two-np",
      photos: [noPrimaryA, noPrimaryB],
      primaryPhotoID: "",
      reclaimableBytes: 2_000,
      averageSimilarity: 0.9
    )
    store.similarState.report = SimilarImagesReport(
      scannedRoots: ["/Users/demo/Pictures"],
      totalImagesScanned: 3,
      groups: [primaryOnlyGroup, twoNonPrimaryGroup],
      totalReclaimableBytes: 2_000
    )
    store.openSimilarComparison(groupID: primaryOnlyGroup.id)
    #expect(store.activeComparisonCandidate == nil)
    #expect(store.similarState.focusedPhotoPath == p1.path)

    store.similarState.selectedPhotoIDs = [noPrimaryA.id, noPrimaryB.id]
    #expect(store.selectedSimilarCount == 1)
    #expect(store.selectedSimilarBytes == 1_000)
  }

  /// 验证相似图片扫描在无报告切换灵敏度、取消、错误及并发重扫代际竞争下正确回滚灵敏度状态。
  @Test(
    "Similar images sensitivity reverts cleanly on scan error, cancellation, and stale generation")
  func similarScanErrorCancellationAndStaleSensitivityRevert() async {
    let engine = ControllableClutterEngine()
    let store = ClutterStore(
      engine: engine,
      initialTab: .similarImages,
      mutationBus: WorkspaceMutationBus()
    )

    store.selectSimilarSensitivity(.strict)
    #expect(store.similarState.sensitivity == .strict)
    #expect(store.similarState.appliedSensitivity == .strict)
    #expect(!store.similarState.isScanning)

    await store.scanSimilarImagesNow()
    #expect(store.similarState.report != nil)

    engine.setNextSimilarError(OhMyMacEngineError.operationFailed("Vision cluster unavailable"))
    store.similarState.sensitivity = .broad
    await store.scanSimilarImagesNow()
    #expect(store.similarState.sensitivity == .strict)
    #expect(store.similarState.lastError?.contains("Vision cluster unavailable") == true)
    #expect(!store.similarState.isScanning)

    engine.setNextSimilarError(CancellationError())
    store.similarState.sensitivity = .balanced
    await store.scanSimilarImagesNow()
    #expect(store.similarState.sensitivity == .strict)
    #expect(store.similarState.lastError == nil)
    #expect(!store.similarState.isScanning)

    engine.setHoldSimilarScans(true)
    store.selectSimilarSensitivity(.broad)
    await engine.waitForSimilarScans(1)
    #expect(store.similarState.isScanning)

    let secondTask = Task { @MainActor in
      await store.scanSimilarImagesNow()
    }
    await engine.waitForSimilarScans(2)
    #expect(!engine.recordedCancelledIDs().isEmpty)

    let staleReport = SimilarImagesReport(scannedRoots: [], totalImagesScanned: 0, groups: [])
    let freshReport = MockOhMyMacEngine.makeSampleSimilarImagesReport(sensitivity: .broad)
    engine.resumeSimilarScan(at: 0, with: .success(staleReport))
    engine.resumeSimilarScan(at: 1, with: .success(freshReport))
    await secondTask.value
    #expect(store.similarState.report?.groups.count == freshReport.groups.count)
    #expect(store.similarState.sensitivity == .broad)

    let cancelledTask = Task { @MainActor in
      store.similarState.sensitivity = .balanced
      await store.scanSimilarImagesNow()
    }
    await engine.waitForSimilarScans(3)
    cancelledTask.cancel()
    engine.resumeSimilarScan(at: 2, with: .success(freshReport))
    await cancelledTask.value
    #expect(store.similarState.sensitivity == .broad)
  }

  /// 验证 ClutterAIReviewSupport 的色调映射、提供商文案与五档结论计数统计。
  @Test("ClutterAIReviewSupport tone mapping, provider captions, and verdict tally")
  func clutterAIReviewToneCaptionsAndTally() {
    #expect(ClutterAIReviewSupport.tone(for: .safeToProceed) == .safe)
    #expect(ClutterAIReviewSupport.tone(for: .reviewCarefully) == .caution)
    #expect(ClutterAIReviewSupport.tone(for: .recommendKeep) == .keep)
    #expect(ClutterAIReviewSupport.tone(for: .suspicious) == .suspicious)
    #expect(ClutterAIReviewSupport.tone(for: .uncertain) == .uncertain)

    let emptyCounts = ClutterAIReviewSupport.tally([])
    #expect(emptyCounts.total == 0)

    let allKinds: [AIReviewVerdictKind] = [
      .safeToProceed,
      .safeToProceed,
      .reviewCarefully,
      .recommendKeep,
      .suspicious,
      .uncertain,
    ]
    let verdicts = allKinds.enumerated().map { idx, kind in
      AIReviewVerdict(
        itemID: "v:\(idx)",
        verdict: kind,
        confidence: 0.9,
        summary: "s",
        rationale: "r",
        suggestedAction: "a",
        provider: .openAIAPI,
        modelID: "gpt-4o-mini",
        reviewedAtEpochSecs: 1_700_000_000
      )
    }
    let tallied = ClutterAIReviewSupport.tally(verdicts)
    #expect(
      tallied == ClutterAIVerdictCounts(safe: 2, caution: 1, keep: 1, suspicious: 1, uncertain: 1))
    #expect(tallied.total == 6)
    #expect(ClutterAIReviewSupport.providerCaption(for: verdicts[0]).contains("gpt-4o-mini"))

    let coordinator = AIReviewCoordinator.makeMock(configured: true)
    let activeCaption = ClutterAIReviewSupport.activeProviderCaption(for: coordinator)
    #expect(activeCaption.contains(coordinator.activeModelID()))
  }

  /// 验证 ClutterAIReviewSupport 全字段元数据构造、重复分组留一防线与清理态锁定拒绝勾选。
  @Test(
    "ClutterAIReviewSupport full cleanup metadata, keep-one duplicate guard, and trashing locks")
  func clutterAIReviewMetadataAndKeepOneDefense() {
    let richItem = CleanupItem(
      id: "dup:rich",
      category: .duplicateFiles,
      subcategory: "Duplicate",
      title: "Archive.tar",
      targetPath: "/Users/demo/Archive.tar",
      resourceID: "/Users/demo/Archive.tar",
      sizeBytes: 99_000,
      inactiveDays: 120,
      risk: .protected,
      action: .advisoryOnly,
      recommendedSelected: false,
      reason: "Keep primary",
      rebuildHint: "Redownload from release page",
      groupID: "g:rich",
      isGroupPrimary: true,
      protectionReason: "Group primary",
      metadataNotes: ["BLAKE3: deadbeef", "Policy: newest"]
    )
    let cleanupInput = ClutterAIReviewSupport.makeCleanupItemInput(from: richItem)
    #expect(cleanupInput.metadata["inactive_days"] == "120")
    #expect(cleanupInput.metadata["rebuild_hint"] == "Redownload from release page")
    #expect(cleanupInput.metadata["group_id"] == "g:rich")
    #expect(cleanupInput.metadata["protection_reason"] == "Group primary")
    #expect(cleanupInput.metadata["metadata_notes"] == "BLAKE3: deadbeef; Policy: newest")
    #expect(cleanupInput.riskOrConfidenceLabel.contains("(primary)"))

    let nonPrimaryA = CleanupItem(
      id: "dup:np:a",
      category: .duplicateFiles,
      subcategory: "Duplicate",
      title: "DocA.pdf",
      targetPath: "/Users/demo/DocA.pdf",
      resourceID: "/Users/demo/DocA.pdf",
      sizeBytes: 10_000,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: false,
      reason: "Copy A",
      groupID: "g:keep-one",
      isGroupPrimary: false
    )
    let nonPrimaryB = CleanupItem(
      id: "dup:np:b",
      category: .duplicateFiles,
      subcategory: "Duplicate",
      title: "DocB.pdf",
      targetPath: "/Users/demo/DocB.pdf",
      resourceID: "/Users/demo/DocB.pdf",
      sizeBytes: 10_000,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: false,
      reason: "Copy B",
      groupID: "g:keep-one",
      isGroupPrimary: false
    )
    let store = ClutterStore(
      engine: MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0),
      initialReport: ClutterScanReport(duplicates: [nonPrimaryA, nonPrimaryB]),
      mutationBus: WorkspaceMutationBus()
    )
    let added = store.applyAISafeCleanupSelection(
      items: [nonPrimaryA, nonPrimaryB],
      safeIDs: [nonPrimaryA.id, nonPrimaryB.id]
    )
    #expect(added == 1)
    #expect(store.selectedIDs == [nonPrimaryA.id])

    store.isTrashing = true
    #expect(store.applyAISafeCleanupSelection(items: [nonPrimaryB], safeIDs: [nonPrimaryB.id]) == 0)
    #expect(store.applyAISafeDownloadSelection(safeIDs: ["any"]) == 0)
    #expect(store.applyAISafeSimilarPhotoSelection(safeIDs: ["any"]) == 0)
    store.isTrashing = false
  }
}
