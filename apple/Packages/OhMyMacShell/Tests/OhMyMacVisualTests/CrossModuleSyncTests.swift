// 验证智能养护、深度清理、杂乱整理、空间透镜、软件管理、隐私防护、云盘与菜单栏之间的跨模块状态联动与已移除文件三态处理。

import FeatureCleanup
import FeatureCloudEmail
import FeatureClutter
import FeatureMenuBar
import FeaturePerformance
import FeatureProtection
import FeatureSmartCare
import FeatureSoftware
import FeatureSpaceLens
import Foundation
import OhMyMacCore
import Testing

/// 覆盖 12 处跨模块状态关联与“文件已不存在”无报错自动同步行为的端到端集成测试套件。
@Suite("CrossModuleSyncTests", .serialized)
@MainActor
struct CrossModuleSyncTests {
  /// 验证智能养护一键安全清理后，所有重叠工作区立即同步移除已清理项并维持重复组主副本不变量。
  @Test(
    "SmartCare safe cleanup prunes Cleanup, Clutter, SpaceLens, Shredder, Software, Privacy, Malware, Cloud"
  )
  func smartCareCleanupPropagatesToAllModules() async {
    let bus = WorkspaceMutationBus()
    let paths = CrossModuleFixturePaths()
    let smartItems = makeFixtureCleanupItems(paths: paths)
    let cleanupReport = makeCleanupReport(items: smartItems)
    let smartReport = makeSmartCareReport(cleanupReport: cleanupReport)
    let engine = MockOhMyMacEngine(
      cleanupReport: cleanupReport,
      simulatedDelayMs: 0,
      smartCareReport: smartReport
    )

    let smartCare = SmartCareStore(
      engine: engine,
      initialReport: smartReport,
      autoLoadPersisted: false,
      mutationBus: bus,
      trashExecutor: { path, _ in URL(fileURLWithPath: path) }
    )
    let cleanup = CleanupStore(engine: engine, initialReport: cleanupReport, mutationBus: bus)
    let clutter = makeFixtureClutterStore(
      engine: engine, paths: paths, duplicates: [smartItems[1], smartItems[2]], bus: bus)
    let spaceLens = makeFixtureSpaceLensStore(engine: engine, paths: paths, bus: bus)
    let software = makeFixtureSoftwareStore(engine: engine, paths: paths, bus: bus)
    let protection = makeFixtureProtectionStore(engine: engine, paths: paths, bus: bus)
    let cloud = makeFixtureCloudStore(engine: engine, paths: paths, bus: bus)

    let summary = await smartCare.executeSafeCleanup()
    #expect(summary.succeededCount == 3)
    #expect(summary.failedCount == 0)

    #expect(cleanup.allItems.map(\.id) == ["cache-firefox"])
    #expect(clutter.report?.downloads.isEmpty == true)
    #expect(clutter.report?.duplicates.isEmpty == true)
    #expect(spaceLens.cleanQueue.isEmpty)
    #expect(spaceLens.shredderStore.targets.isEmpty)
    #expect(software.spaceReport?.appCacheSummaries.isEmpty == true)
    #expect(protection.privacyStore.report?.findings.isEmpty == true)
    #expect(protection.malwareStore.report?.threats.isEmpty == true)
    #expect(cloud.report?.items.isEmpty == true)
  }

  /// 封装跨模块联动测试用例共享的虚拟文件路径集合。
  private struct CrossModuleFixturePaths {
    let cachePath = "/Users/tester/Library/Caches/Google/Chrome/Cache"
    let dupPrimaryPath = "/Users/tester/Downloads/archive-a.zip"
    let dupCopyPath = "/Users/tester/Downloads/archive-b.zip"
    let cloudPath = "/Users/tester/Library/Mobile Documents/com~apple~CloudDocs/Docs/stale.bin"
    let keepPath = "/Users/tester/Library/Caches/Firefox/Profiles"
  }

  /// 构造包含缓存、重复组、旧安装包与保留项的跨模块清理条目集合。
  private func makeFixtureCleanupItems(paths: CrossModuleFixturePaths) -> [CleanupItem] {
    [
      makeCleanupItem(
        id: "cache-chrome", category: .systemAndAppCaches, path: paths.cachePath, size: 4096),
      makeCleanupItem(
        id: "dup-1", category: .duplicateFiles, path: paths.dupPrimaryPath, size: 2048,
        group: ("grp-1", true)),
      makeCleanupItem(
        id: "dup-2", category: .duplicateFiles, path: paths.dupCopyPath, size: 2048,
        group: ("grp-1", false)),
      makeCleanupItem(
        id: "cloud-item", category: .oldInstallers, path: paths.cloudPath, size: 1024),
      makeCleanupItem(
        id: "cache-firefox", category: .systemAndAppCaches, path: paths.keepPath, size: 512,
        recommendedSelected: false),
    ]
  }

  /// 构造绑定至共享变更总线的杂乱整理测试状态容器。
  private func makeFixtureClutterStore(
    engine: MockOhMyMacEngine,
    paths: CrossModuleFixturePaths,
    duplicates: [CleanupItem],
    bus: WorkspaceMutationBus
  ) -> ClutterStore {
    ClutterStore(
      engine: engine,
      initialReport: ClutterScanReport(
        scannedRoots: ["/Users/tester/Downloads"],
        availableVolumes: [],
        downloads: [
          DownloadClutterItem(
            id: "dl-1", title: "archive-b.zip", path: paths.dupCopyPath, sizeBytes: 2048,
            sourceKind: .chrome, sourceLabel: "Chrome", itemKind: .archive,
            inactiveDays: 40, isProtected: false)
        ],
        duplicates: duplicates,
        largeOldFiles: [],
        aiClutter: [],
        totalReclaimableBytes: 2048,
        warnings: [],
        durationMs: 1,
        scannedAtEpochSecs: 100
      ),
      mutationBus: bus
    )
  }

  /// 构造包含队列与粉碎目标的空间透镜测试状态容器。
  private func makeFixtureSpaceLensStore(
    engine: MockOhMyMacEngine,
    paths: CrossModuleFixturePaths,
    bus: WorkspaceMutationBus
  ) -> SpaceLensStore {
    let store = SpaceLensStore(
      engine: engine,
      initialQueue: [
        SpaceLensQueueItem(
          name: "Cache", path: paths.cachePath,
          kind: .directory, sizeBytes: 4096)
      ],
      mutationBus: bus
    )
    store.shredderStore.targets = [
      ShredTargetInspection(
        path: paths.dupCopyPath, name: "archive-b.zip", kind: .file,
        sizeBytes: 2048, itemCount: 1, safety: .allowed
      )
    ]
    return store
  }

  /// 构造包含全局缓存空间报告的应用管理测试状态容器。
  private func makeFixtureSoftwareStore(
    engine: MockOhMyMacEngine,
    paths: CrossModuleFixturePaths,
    bus: WorkspaceMutationBus
  ) -> SoftwareStore {
    SoftwareStore(
      engine: engine,
      autoRefreshOnAppear: false,
      initialSpaceReport: GlobalSpaceReport(
        totalCacheBytes: 4096,
        totalOrphanBytes: 0,
        totalQuickCleanBytes: 0,
        appCacheSummaries: [
          AppCacheSummary(
            appID: "chrome", appName: "Chrome", source: .appBundle,
            installPath: "/Applications/Google Chrome.app", isProtected: false,
            cacheBytes: 4096, artifactCount: 1, categoriesSummary: "Caches",
            artifacts: [
              AssociatedArtifact(
                id: "art-chrome", path: paths.cachePath, displayName: "Chrome Cache",
                sizeBytes: 4096, confidence: .exact, category: .cache,
                reason: "Browser cache", safeToClean: true)
            ]
          )
        ],
        orphanGroups: [],
        quickCleanItems: []
      ),
      mutationBus: bus
    )
  }

  /// 构造包含隐私浏览器缓存与恶意威胁记录的安全防护测试状态容器。
  private func makeFixtureProtectionStore(
    engine: MockOhMyMacEngine,
    paths: CrossModuleFixturePaths,
    bus: WorkspaceMutationBus
  ) -> ProtectionStore {
    ProtectionStore(
      engine: engine,
      privacyStore: PrivacyStore(
        engine: engine,
        initialReport: PrivacyScanReport(
          findings: [
            PrivacyFinding(
              id: "priv-chrome", category: .browserCache, browser: .chrome,
              title: "Chrome Cache", subtitle: "Default", targetPath: paths.cachePath,
              sizeBytes: 4096, itemCount: 10, browserRunning: false,
              whitelistedCookieCount: 0, isSelectable: true)
          ],
          cookieWhitelist: [],
          runningBrowsers: [],
          safariFdaRestricted: false,
          totalSizeBytes: 4096,
          totalItemCount: 10,
          warnings: [],
          durationMs: 1,
          scannedAtEpochSecs: 100
        ),
        autoScanOnAppear: false,
        mutationBus: bus
      ),
      malwareStore: MalwareStore(
        engine: engine,
        initialReport: MalwareScanReport(
          mode: .quick,
          threats: [
            MalwareThreat(
              id: "thr-1", ruleID: "R1", ruleName: "Test", family: "Test",
              severity: .high, layer: .sha256Hash, filePath: paths.dupCopyPath,
              archiveMember: nil, sha256Hex: String(repeating: "a", count: 64),
              fileSizeBytes: 2048, description: "test", matchedIndicators: [],
              canQuarantine: true, protectionReason: nil, detectedAtEpochSecs: 100
            )
          ],
          scannedFileCount: 10, scannedArchiveEntries: 0, skippedWhitelistedCount: 0,
          restrictedDirCount: 0, ruleDb: MalwareRuleDbInfo(), warnings: [],
          durationMs: 1, scannedAtEpochSecs: 100
        ),
        autoLoadOnAppear: false,
        mutationBus: bus
      ),
      autoScanOnAppear: false,
      mutationBus: bus
    )
  }

  /// 构造包含本地已下载云盘文件的云盘清理测试状态容器。
  private func makeFixtureCloudStore(
    engine: MockOhMyMacEngine,
    paths: CrossModuleFixturePaths,
    bus: WorkspaceMutationBus
  ) -> CloudCleanupStore {
    CloudCleanupStore(
      engine: engine,
      initialReport: CloudScanReport(
        providers: [
          CloudProviderSummary(
            provider: .iCloudDrive, displayName: "iCloud Drive",
            mountPath: "/Users/tester/Library/Mobile Documents",
            downloadedFileCount: 1, datalessFileCount: 0,
            localPhysicalBytes: 1024, cloudOnlyLogicalBytes: 0,
            totalLogicalBytes: 1024, supportsSafeEviction: true
          )
        ],
        items: [
          CloudStorageItem(
            id: "cloud-1", provider: .iCloudDrive, displayName: "stale.bin",
            path: paths.cloudPath, relativePath: "Docs/stale.bin",
            logicalBytes: 1024, physicalBytes: 1024, isDataless: false,
            lastAccessedEpochSecs: 100, modifiedEpochSecs: 100,
            ageDays: 10, supportsSafeEviction: true
          )
        ],
        totalLocalPhysicalBytes: 1024, totalCloudOnlyLogicalBytes: 0,
        totalDownloadedFiles: 1, totalDatalessFiles: 0,
        restrictedDirCount: 0, warnings: [], durationMs: 1
      ),
      autoScanOnAppear: false,
      mutationBus: bus
    )
  }

  /// 验证深度清理执行后切页重载缓存不会让已清理项复活，且遇到磁盘已不存在文件时归类为已同步而非失败。
  @Test(
    "DeepCleanup does not resurrect cleaned items and handles already-gone files without failure")
  func deepCleanupNoResurrectionAndAlreadyGoneSemantics() async {
    let bus = WorkspaceMutationBus()
    let missingPath = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-already-gone-\(UUID().uuidString).tmp").path
    let item = makeCleanupItem(
      id: "missing-1", category: .systemAndAppCaches, path: missingPath, size: 8192)
    let report = makeCleanupReport(items: [item])
    let smartReport = makeSmartCareReport(cleanupReport: report)
    let engine = MockOhMyMacEngine(
      cleanupReport: report,
      simulatedDelayMs: 0,
      smartCareReport: smartReport
    )
    let activitiesBefore = (try? engine.listActivities(limit: 50, module: .cleanup))?.count ?? 0

    let smartCare = SmartCareStore(
      engine: engine,
      initialReport: smartReport,
      autoLoadPersisted: false,
      mutationBus: bus
    )
    let cleanup = CleanupStore(engine: engine, initialReport: report, mutationBus: bus)
    #expect(cleanup.selectedCount == 1)

    let execSummary = await cleanup.executeSelectedCleanup()
    #expect(execSummary.succeededCount == 0)
    #expect(execSummary.failedCount == 0)
    #expect(execSummary.alreadyGoneCount == 1)
    #expect(execSummary.freedBytes == 0)
    #expect(cleanup.allItems.isEmpty)

    cleanup.reloadCachedReport(fallbackReport: smartCare.report?.cleanupReport)
    #expect(cleanup.allItems.isEmpty)
    #expect(smartCare.report?.cleanupReport?.items.isEmpty == true)

    let activitiesAfter = (try? engine.listActivities(limit: 50, module: .cleanup))?.count ?? 0
    #expect(activitiesAfter == activitiesBefore)
  }

  /// 验证软件更新与权限撤销事件会同步驱动 SmartCare 更新计数与安全防护懒刷新标记。
  @Test("Software changes sync SmartCare update card and mark Protection TCC stale")
  func softwareAndProtectionCrossSync() async {
    let bus = WorkspaceMutationBus()
    let engine = MockOhMyMacEngine()
    let baseReport = SmartCareReport(
      cards: [
        SmartCareCard(
          dimension: .update, status: .actionable, headline: "2 项可用更新",
          detail: "2 updates", reclaimableBytes: 0, safeReclaimableBytes: 0,
          issueCount: 2, safeItemCount: 0, targetSection: "software")
      ],
      healthScore: MacHealthScore(score: 90, grade: .excellent),
      totalReclaimableBytes: 0,
      safeReclaimableBytes: 0,
      totalIssueCount: 2,
      safeActionableItemIDs: [],
      cleanupReport: nil,
      recommendations: [],
      scannedAtEpochSecs: 100,
      durationMs: 5
    )
    let customEngine = MockOhMyMacEngine(simulatedDelayMs: 0, smartCareReport: baseReport)
    let smartCare = SmartCareStore(
      engine: customEngine,
      initialReport: baseReport,
      autoLoadPersisted: false,
      mutationBus: bus
    )
    let protection = ProtectionStore(
      engine: engine,
      initialReport: TccGlobalAuditReport(
        byService: [],
        byApplication: [],
        userDBRestricted: false,
        systemDBRestricted: false,
        totalAllowedCount: 0,
        highRiskAppCount: 0,
        orphanGrantCount: 0,
        unsignedAppCount: 0,
        scannedAtEpochSecs: 100
      ),
      autoScanOnAppear: false,
      mutationBus: bus
    )

    bus.publish(
      .softwareChanged(
        uninstalledBundleIDs: ["com.example.demo"], removedPaths: [], resolvedUpdateCount: 2)
    )
    let deadline = ContinuousClock.now + .seconds(5)
    while ContinuousClock.now < deadline {
      let currentCard = smartCare.report?.cards.first(where: { $0.dimension == .update })
      if currentCard?.issueCount == 0 && currentCard?.status == .clean {
        break
      }
      try? await Task.sleep(for: .milliseconds(25))
    }

    #expect(protection.needsTccRefresh)
    let updateCard = smartCare.report?.cards.first(where: { $0.dimension == .update })
    #expect(updateCard?.issueCount == 0)
    #expect(updateCard?.status == SmartCareDimensionStatus.clean)
  }

  /// 构造用于跨模块集成测试的清理条目夹具。
  private func makeCleanupItem(
    id: String,
    category: CleanupCategory,
    path: String,
    size: UInt64,
    group: (id: String, isPrimary: Bool)? = nil,
    recommendedSelected: Bool? = nil
  ) -> CleanupItem {
    let isPrimary = group?.isPrimary ?? false
    return CleanupItem(
      id: id,
      category: category,
      subcategory: "Test",
      title: id,
      targetPath: path,
      resourceID: path,
      sizeBytes: size,
      inactiveDays: 30,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: recommendedSelected ?? !isPrimary,
      reason: "test",
      groupID: group?.id,
      groupTitle: group?.id,
      isGroupPrimary: isPrimary,
      protectionReason: nil
    )
  }

  /// 构造包含给定清理条目集合的深度清理报告夹具。
  private func makeCleanupReport(items: [CleanupItem]) -> CleanupScanReport {
    let totalBytes = items.filter { !$0.isGroupPrimary }.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    return CleanupScanReport(
      items: items,
      categorySummaries: CleanupCategory.allCases.map { cat in
        let matched = items.filter { $0.category == cat }
        return CategorySummary(
          category: cat,
          itemCount: UInt32(matched.count),
          reclaimableBytes: matched.filter { !$0.isGroupPrimary }
            .reduce(UInt64(0)) { $0 &+ $1.sizeBytes },
          protectedCount: 0
        )
      },
      totalReclaimableBytes: totalBytes,
      safeReclaimableBytes: totalBytes
    )
  }

  /// 构造携带内嵌清理报告与安全一键清理标识集合的智能养护报告夹具。
  private func makeSmartCareReport(cleanupReport: CleanupScanReport) -> SmartCareReport {
    let safeIDs = cleanupReport.items.filter { $0.recommendedSelected && !$0.isGroupPrimary }
      .map(\.id)
    return SmartCareReport(
      cards: [
        SmartCareCard(
          dimension: .clean,
          status: .actionable,
          headline: "Clean",
          detail: "Clean",
          reclaimableBytes: cleanupReport.totalReclaimableBytes,
          safeReclaimableBytes: cleanupReport.safeReclaimableBytes,
          issueCount: UInt32(safeIDs.count),
          safeItemCount: UInt32(safeIDs.count),
          targetSection: "deep_cleanup"
        )
      ],
      healthScore: MacHealthScore(score: 80, grade: .good),
      totalReclaimableBytes: cleanupReport.totalReclaimableBytes,
      safeReclaimableBytes: cleanupReport.safeReclaimableBytes,
      totalIssueCount: UInt32(safeIDs.count),
      safeActionableItemIDs: safeIDs,
      cleanupReport: cleanupReport,
      recommendations: [],
      scannedAtEpochSecs: 100,
      durationMs: 10
    )
  }
}
