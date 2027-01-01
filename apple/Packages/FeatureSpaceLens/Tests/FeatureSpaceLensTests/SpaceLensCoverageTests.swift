// 覆盖空间透镜格式化、布局边界、导航互动、废纸篓部分失败/错误、云盘驱逐与 AI 复核辅助的单元测试。

import CoreGraphics
import Foundation
import OhMyMacCore
import OhMyMacUI
import SwiftUI
import Testing

@testable import FeatureSpaceLens

/// 覆盖空间透镜格式化、布局退化边界、交互动作、异常回退与 AI 复核支持的单元测试套件。
@MainActor
@Suite("Coverage: FeatureSpaceLens Formatting, Layout, Store & AI Support")
struct SpaceLensCoverageTests {
  /// 验证工作区模式、视图模式、字节/占比/截断格式化、全部节点色板与主目录路径压缩。
  @Test("SpaceLensFormatting covers modes, byte/share/title formatting, tints, and compact paths")
  func spaceLensFormattingCoversAllVariants() {
    for mode in SpaceLensWorkspaceMode.allCases {
      #expect(mode.id == mode.rawValue)
      #expect(!mode.displayName.isEmpty)
      #expect(!mode.systemImage.isEmpty)
    }
    for viewMode in SpaceLensViewMode.allCases {
      #expect(viewMode.id == viewMode.rawValue)
      #expect(!viewMode.displayName.isEmpty)
      #expect(!viewMode.systemImage.isEmpty)
    }

    #expect(SpaceLensFormatting.formatBytes(0) == "0 B")
    #expect(!SpaceLensFormatting.formatBytes(2_500_000).isEmpty)
    #expect(!SpaceLensFormatting.formatBytes(UInt64.max).isEmpty)

    #expect(SpaceLensFormatting.formatShare(-0.5) == "0.0%")
    #expect(SpaceLensFormatting.formatShare(0.0) == "0.0%")
    #expect(SpaceLensFormatting.formatShare(0.0004) == "<0.1%")
    #expect(SpaceLensFormatting.formatShare(0.426) == "42.6%")
    #expect(SpaceLensFormatting.formatShare(1.8) == "100.0%")

    #expect(SpaceLensFormatting.truncateTitle("short", maxChars: 10) == "short")
    #expect(SpaceLensFormatting.truncateTitle("abcdef", maxChars: 2) == "abcdef")
    #expect(SpaceLensFormatting.truncateTitle("VeryLongFolderName", maxChars: 8) == "VeryLon…")

    let kinds: [SpaceNodeKind] = [.directory, .appBundle, .file, .otherAggregated]
    for scheme in [ColorScheme.light, ColorScheme.dark] {
      for (idx, kind) in kinds.enumerated() {
        let normal = SpaceLensNode(
          id: "n-\(idx)", name: "Node", path: "/tmp/n", kind: kind, sizeBytes: 100
        )
        _ = SpaceLensFormatting.nodeTint(for: normal, rank: -idx, colorScheme: scheme)
        let protected = SpaceLensNode(
          id: "p-\(idx)", name: "Prot", path: "/System", kind: kind, sizeBytes: 100,
          isProtected: true
        )
        _ = SpaceLensFormatting.nodeTint(for: protected, rank: idx, colorScheme: scheme)
      }
    }

    let home = FileManager.default.homeDirectoryForCurrentUser.path
    #expect(SpaceLensFormatting.compactParentDisplay(path: home) == "~")
    #expect(SpaceLensFormatting.compactParentDisplay(path: "\(home)/Docs") == "~/Docs")
    #expect(SpaceLensFormatting.compactParentDisplay(path: "/Volumes/Media") == "/Volumes/Media")
  }

  /// 验证气泡图与矩形树图在空节点、过小画布、竖屏画布及外接框计算下的边界行为。
  @Test("Layout engine handles empty inputs, tiny bounds, portrait treemap, and boundingRect")
  func layoutEngineBoundaryCases() throws {
    let sampleNodes = Array(MockOhMyMacEngine.sampleSpaceLensRootLevel().nodes.prefix(4))
    let tiny = CGRect(x: 0, y: 0, width: 2, height: 2)
    let normalRect = CGRect(x: 0, y: 0, width: 400, height: 300)
    #expect(SpaceLensLayoutEngine.packCircles(nodes: [], in: normalRect).isEmpty)
    #expect(SpaceLensLayoutEngine.packCircles(nodes: sampleNodes, in: tiny).isEmpty)
    #expect(SpaceLensLayoutEngine.squarifiedTreemap(nodes: [], in: normalRect).isEmpty)
    #expect(SpaceLensLayoutEngine.squarifiedTreemap(nodes: sampleNodes, in: tiny).isEmpty)

    let portrait = CGRect(x: 0, y: 0, width: 220, height: 520)
    let tiles = SpaceLensLayoutEngine.squarifiedTreemap(nodes: sampleNodes, in: portrait)
    #expect(tiles.count == sampleNodes.count)
    #expect(tiles.allSatisfy { $0.rect.width > 0 && $0.rect.height > 0 })

    let bubbles = SpaceLensLayoutEngine.packCircles(
      nodes: Array(sampleNodes.prefix(2)), in: portrait
    )
    let firstBubble = try #require(bubbles.first)
    #expect(firstBubble.boundingRect.width == firstBubble.radius * 2)
    #expect(firstBubble.boundingRect.height == firstBubble.radius * 2)
  }

  /// 验证空间透镜焦点节点优先级、进度归一化、根目录显示名、自动首扫、扫描失败与层级查询错误。
  @Test("SpaceLensStore focusedNode, progress fraction, root display names, and scan/level errors")
  func spaceLensStorePropertiesProgressAndErrors() async throws {
    let home = WorkspacePathMatcher.normalize(FileManager.default.homeDirectoryForCurrentUser.path)
    let engine = ProgrammableSpaceLensEngine()
    engine.configure { $0.emitProgressEvents = true }

    let homeStore = SpaceLensStore(
      engine: engine, initialRootPath: home, mutationBus: WorkspaceMutationBus()
    )
    #expect(homeStore.selectedRootDisplayName == L10n.tr("spaceLens.folder.home"))
    #expect(homeStore.scanProgressFraction == 0.12)
    homeStore.scanProgress = ScanProgressEvent(
      stage: "s", message: "m", completedSteps: 1, totalSteps: 1000, discoveredCount: 0
    )
    #expect(homeStore.scanProgressFraction == 0.04)

    homeStore.selectedRootPath = "/"
    #expect(homeStore.selectedRootDisplayName == L10n.tr("spaceLens.folder.startupDisk"))
    homeStore.selectedRootPath = "/Volumes/ArchiveDrive"
    #expect(homeStore.selectedRootDisplayName == "ArchiveDrive")

    homeStore.loadInitialScanIfNeeded()
    for _ in 0..<80 where homeStore.summary == nil {
      try await Task.sleep(for: .milliseconds(10))
    }
    #expect(homeStore.summary != nil)
    #expect(homeStore.scanProgress?.completedSteps == 100)

    let nodes = try #require(homeStore.currentLevel?.nodes)
    #expect(nodes.count >= 2)
    homeStore.selectedNodeID = nodes[0].id
    #expect(homeStore.focusedNode?.id == nodes[0].id)
    homeStore.hoveredNodeID = nodes[1].id
    #expect(homeStore.focusedNode?.id == nodes[1].id)
    homeStore.hoveredNodeID = nil
    homeStore.selectedNodeID = nil
    #expect(homeStore.focusedNode == nil)

    engine.configure { $0.scanError = OhMyMacEngineError.operationFailed("disk timeout") }
    await homeStore.performScan(rootPath: "/Users/demo")
    #expect(homeStore.errorMessage == "disk timeout")

    engine.configure {
      $0.scanError = nil
      $0.queryLevelError = OhMyMacEngineError.operationFailed("expired session")
    }
    homeStore.navigate(to: "/Users/demo")
    #expect(homeStore.errorMessage == "expired session")
  }

  /// 验证画布二击下钻、双击入队/拒收、队列增删与清空、自定义目录选择、云盘驱逐与废纸篓目录刷新。
  @Test("SpaceLensStore+Actions interactions, folder picker, cloud eviction, and trash refresh")
  func spaceLensActionsInteractionsAndBusSync() async throws {
    let bus = WorkspaceMutationBus()
    let engine = ProgrammableSpaceLensEngine()
    var pickedPath: String? = "/Users/demo"
    var previewed: [String] = []
    let store = SpaceLensStore(
      engine: engine,
      initialRootPath: "/Users/demo",
      mutationBus: bus,
      quickLookHandler: { path in
        previewed.append(path)
        return true
      },
      folderPickerHandler: { _, _ in pickedPath }
    )
    await store.performScan()

    let projects = try #require(store.currentLevel?.nodes.first { $0.name == "Projects" })
    store.handleCanvasSingleClick(projects)
    #expect(store.selectedNodeID == projects.id)
    store.handleCanvasSingleClick(projects)
    #expect(store.currentLevel?.currentPath == "/Users/demo/Projects")
    store.navigateUp()

    let backup = try #require(
      store.currentLevel?.nodes.first { $0.name == "2025-Raw-Backup.tar.zst" }
    )
    let ssh = try #require(store.currentLevel?.nodes.first { $0.name == ".ssh" })
    let other = try #require(store.currentLevel?.nodes.first { $0.kind == .otherAggregated })

    store.handleCanvasDoubleClick(backup)
    #expect(store.isDirectlyQueued(backup.path))
    store.requestTrashConfirmation()
    store.toggleQueueItem(for: backup)
    #expect(store.cleanQueue.isEmpty)
    #expect(!store.isConfirmingTrash)

    store.handleCanvasDoubleClick(ssh)
    #expect(store.noticeMessage != nil)
    store.handlePrimaryNodeActivation(backup)
    #expect(store.isDirectlyQueued(backup.path))
    store.handlePrimaryNodeActivation(other)
    #expect(store.noticeMessage != nil)

    store.requestTrashConfirmation()
    store.removeFromQueue(path: backup.path)
    #expect(store.cleanQueue.isEmpty)
    #expect(!store.isConfirmingTrash)

    store.addToQueue(backup)
    store.requestTrashConfirmation()
    store.clearQueue()
    #expect(store.cleanQueue.isEmpty)
    #expect(!store.isConfirmingTrash)

    store.hoveredNodeID = other.id
    #expect(!store.previewFocusedNodeInQuickLook())
    #expect(store.previewInQuickLook(path: backup.path))
    #expect(previewed == [backup.path])

    pickedPath = nil
    store.chooseCustomFolderAndScan()
    pickedPath = "/Users/demo/CustomPick"
    store.chooseCustomFolderAndScan()
    for _ in 0..<80 where store.summary?.rootPath != "/Users/demo/CustomPick" {
      try await Task.sleep(for: .milliseconds(10))
    }
    #expect(store.summary?.rootPath == "/Users/demo/CustomPick")

    store.addToQueue(backup)
    bus.publish(.cloudFilesEvicted(paths: [backup.path]))
    #expect(store.cleanQueue.isEmpty)

    let trashLevel = SpaceLensLevelView(
      sessionID: try #require(store.summary?.sessionID),
      currentPath: "/Users/demo/.Trash/subdir",
      parentPath: "/Users/demo/.Trash",
      breadcrumbs: [SpaceLensBreadcrumb(name: "Trash", path: "/Users/demo/.Trash/subdir")],
      totalBytes: 0,
      nodes: []
    )
    store.currentLevel = trashLevel
    engine.configure { $0.customLevelView = trashLevel }
    bus.publish(.trashEmptied(source: .deepCleanup, volumePaths: ["/"]))
    #expect(store.currentLevel?.currentPath == "/Users/demo/.Trash/subdir")
    engine.configure { $0.customLevelView = nil }
  }

  /// 验证废纸篓移入遇到部分失败、全量失败、剪枝抛错兜底对账以及扫描期间外置卷弹出中止扫描。
  @Test("Trash execution covers partial failure, total failure, prune fallback, and eject cancel")
  func trashPartialTotalFailureAndPruneErrorFallback() async throws {
    let engine = ProgrammableSpaceLensEngine()
    let partialStore = SpaceLensStore(
      engine: engine,
      initialRootPath: "/Users/demo",
      mutationBus: WorkspaceMutationBus(),
      trashMover: { path, _ in
        if path.hasSuffix("Projects") {
          throw OhMyMacEngineError.operationFailed("busy folder")
        }
        return URL(fileURLWithPath: "/Users/demo/.Trash/moved")
      }
    )
    await partialStore.performScan()
    let backup = try #require(
      partialStore.currentLevel?.nodes.first { $0.name == "2025-Raw-Backup.tar.zst" }
    )
    let projects = try #require(partialStore.currentLevel?.nodes.first { $0.name == "Projects" })
    partialStore.addToQueue(backup)
    partialStore.addToQueue(projects)
    await partialStore.executeMoveQueueToTrash()
    #expect(partialStore.noticeMessage != nil)
    #expect(partialStore.cleanQueue.map(\.path) == [projects.path])

    let failStore = SpaceLensStore(
      engine: engine,
      initialRootPath: "/Users/demo",
      mutationBus: WorkspaceMutationBus(),
      trashMover: { _, _ in
        throw OhMyMacEngineError.operationFailed("permission denied")
      }
    )
    await failStore.performScan()
    failStore.addToQueue(projects)
    await failStore.executeMoveQueueToTrash()
    #expect(failStore.errorMessage?.contains("permission denied") == true)

    engine.configure { $0.pruneError = OhMyMacEngineError.operationFailed("prune failed") }
    let pruneFailStore = SpaceLensStore(
      engine: engine,
      initialRootPath: "/Users/demo",
      mutationBus: WorkspaceMutationBus(),
      trashMover: { _, _ in URL(fileURLWithPath: "/Users/demo/.Trash/x") }
    )
    await pruneFailStore.performScan()
    let reconcileBefore = engine.recordedReconcileCalls()
    pruneFailStore.addToQueue(backup)
    await pruneFailStore.executeMoveQueueToTrash()
    #expect(pruneFailStore.errorMessage == "prune failed")
    #expect(engine.recordedReconcileCalls() == reconcileBefore + 1)

    let ejectStore = SpaceLensStore(
      engine: ProgrammableSpaceLensEngine(),
      initialRootPath: "/Volumes/External",
      mutationBus: WorkspaceMutationBus()
    )
    ejectStore.isScanning = true
    ejectStore.activeOperationID = "op-eject"
    ejectStore.mutationBus.publish(
      .volumeEjected(source: .settings, mountPaths: ["/Volumes/External"])
    )
    #expect(!ejectStore.isScanning)
    #expect(ejectStore.summary == nil)
  }

  /// 验证空间透镜 AI 复核支持的色调、模型标题以及受限节点和阻止/普通粉碎目标风险标签。
  @Test("SpaceLensAIReviewSupport tones, provider caption, and restricted/blocked risk labels")
  func spaceLensAIReviewTonesCaptionAndRiskLabels() {
    #expect(SpaceLensAIReviewSupport.verdictTone(for: .safeToProceed) == .safe)
    #expect(SpaceLensAIReviewSupport.verdictTone(for: .reviewCarefully) == .caution)
    #expect(SpaceLensAIReviewSupport.verdictTone(for: .recommendKeep) == .keep)
    #expect(SpaceLensAIReviewSupport.verdictTone(for: .suspicious) == .suspicious)
    #expect(SpaceLensAIReviewSupport.verdictTone(for: .uncertain) == .uncertain)

    let sampleVerdict = AIReviewVerdict(
      itemID: "v1", verdict: .recommendKeep, confidence: 0.9, summary: "s",
      rationale: "r", suggestedAction: "a", provider: .openAIAPI,
      modelID: "gpt-4.1", reviewedAtEpochSecs: 1_775_000_000
    )
    #expect(SpaceLensAIReviewSupport.providerCaption(for: sampleVerdict).contains("gpt-4.1"))

    let restrictedNode = SpaceLensNode(
      id: "r1", name: "Restricted", path: "/Users/demo/Secret", kind: .directory,
      sizeBytes: 100, isRestricted: true
    )
    #expect(
      SpaceLensAIReviewSupport.makeNodeInput(restrictedNode).riskOrConfidenceLabel
        == "caution restricted review"
    )

    let blockedTarget = ShredTargetInspection(
      path: "/System/Library/Core", name: "Core", kind: .directory, sizeBytes: 100,
      safety: .blocked(reason: "SIP protected")
    )
    let allowedPlainTarget = ShredTargetInspection(
      path: "/Users/demo/Desktop/note.txt", name: "note.txt", kind: .file, sizeBytes: 42,
      safety: .allowed
    )
    let blockedInput = SpaceLensAIReviewSupport.makeShredTargetInput(blockedTarget)
    #expect(blockedInput.metadata["blockReason"] == "SIP protected")
    #expect(blockedInput.riskOrConfidenceLabel == "protected system keep")
    #expect(
      SpaceLensAIReviewSupport.makeShredTargetInput(allowedPlainTarget).riskOrConfidenceLabel
        == "caution review"
    )
  }

  /// 验证空间透镜 AI 复核五档计数统计、未审阅队列零告警以及空/已配置/未配置三类触发路径。
  @Test("SpaceLensAIReviewSupport batchCounts, unreviewed queue count, and triggerReview branches")
  func spaceLensAIReviewCountsAndTriggers() async throws {
    let credStore = InMemoryAICredentialStore(apiKeys: [
      .openAIAPI: AIAPIKeyCredential(apiKey: "sk-space-5", updatedAtEpochSecs: 1_775_000_000)
    ])
    let coordinator = AIReviewCoordinator(
      configStore: InMemoryAIProviderConfigStore(),
      credentialStore: credStore,
      codexOAuthClient: OpenAICodexOAuthClient(credentialStore: credStore),
      service: AllVerdictsSpaceLensAIService(verdicts: [
        "s1": .safeToProceed,
        "s2": .reviewCarefully,
        "s3": .recommendKeep,
        "s4": .suspicious,
        "s5": .uncertain,
      ]),
      mutationBus: WorkspaceMutationBus()
    )
    let inputs = ["s1", "s2", "s3", "s4", "s5"].map {
      AIReviewItemInput(
        id: $0, title: $0, subtitle: $0, categoryLabel: "file",
        riskOrConfidenceLabel: "caution", actionSummary: "check"
      )
    }
    SpaceLensAIReviewSupport.triggerReview(
      coordinator: coordinator, configActions: nil, items: [],
      scopeKey: SpaceLensAIReviewSupport.explorerScopeKey
    )
    SpaceLensAIReviewSupport.triggerReview(
      coordinator: coordinator, configActions: nil, items: inputs,
      scopeKey: SpaceLensAIReviewSupport.explorerScopeKey
    )
    for _ in 0..<80
    where coordinator.verdict(
      for: "s5", in: .spaceLens, scopeKey: SpaceLensAIReviewSupport.explorerScopeKey
    ) == nil {
      try await Task.sleep(for: .milliseconds(10))
    }
    let counts = SpaceLensAIReviewSupport.batchCounts(
      for: ["s1", "s2", "s3", "s4", "s5", "unreviewed"],
      coordinator: coordinator,
      scopeKey: SpaceLensAIReviewSupport.explorerScopeKey
    )
    #expect(
      counts == SpaceLensAIReviewCounts(safe: 1, caution: 1, keep: 1, suspicious: 1, uncertain: 1)
    )
    #expect(counts.total == 5)

    let unreviewedQueueItem = SpaceLensQueueItem(
      name: "Unreviewed", path: "/Users/demo/unreviewed.bin", kind: .file, sizeBytes: 10
    )
    #expect(
      SpaceLensAIReviewSupport.queueWarningCount(
        for: [unreviewedQueueItem],
        coordinator: coordinator,
        scopeKey: SpaceLensAIReviewSupport.queueScopeKey
      ) == 0
    )

    let unconfigured = AIReviewCoordinator.makeMock(
      configured: false, mutationBus: WorkspaceMutationBus()
    )
    SpaceLensAIReviewSupport.triggerReview(
      coordinator: unconfigured,
      configActions: nil,
      items: Array(inputs.prefix(1)),
      scopeKey: SpaceLensAIReviewSupport.shredderScopeKey
    )
    for _ in 0..<80
    where unconfigured.domainError(
      for: .spaceLens, scopeKey: SpaceLensAIReviewSupport.shredderScopeKey
    ) == nil {
      try await Task.sleep(for: .milliseconds(10))
    }
    #expect(
      unconfigured.domainError(
        for: .spaceLens, scopeKey: SpaceLensAIReviewSupport.shredderScopeKey
      ) != nil
    )
  }
}
