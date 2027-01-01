// 覆盖隐私痕迹清理、跨模块剪枝补刷与 TCC 权限审计容器的正负例和特殊边界单元测试。

import Foundation
import OhMyMacCore
import Synchronization
import Testing

@testable import FeatureProtection

/// 覆盖 PrivacyStore、PrivacyStore+Sync 与 ProtectionStore 全部边界及异常路径的单元测试套件。
@MainActor
@Suite("Coverage: FeatureProtection Privacy & TCC Store Boundaries")
struct ProtectionPrivacyAndTccCoverageTests {
  /// 验证 PrivacyStore 聚合统计属性、分组折叠切换、白名单弹窗打开与提示横幅关闭行为。
  @Test("PrivacyStore computed counters, group collapse, whitelist editor, and dismiss actions")
  func privacyStoreComputedCountersAndControls() async throws {
    let engine = ProgrammableProtectionEngine()
    let emptyStore = PrivacyStore(
      engine: engine, initialReport: nil, autoScanOnAppear: false,
      mutationBus: WorkspaceMutationBus()
    )
    #expect(emptyStore.cleanableFindingCount == 0)
    #expect(emptyStore.totalSizeBytes == 0)
    #expect(emptyStore.totalItemCount == 0)
    #expect(!emptyStore.hasActiveFilter)
    #expect(!emptyStore.areAllFilteredCleanableSelected)
    await emptyStore.loadIfNeeded()
    #expect(engine.recordedPrivacyScans() == 0)

    let autoStore = PrivacyStore(
      engine: engine, initialReport: nil, autoScanOnAppear: true,
      mutationBus: WorkspaceMutationBus()
    )
    await autoStore.loadIfNeeded()
    #expect(engine.recordedPrivacyScans() == 1)
    #expect(autoStore.totalSizeBytes > 0)
    #expect(autoStore.totalItemCount > 0)
    #expect(autoStore.cleanableFindingCount > 0)
    let firstGroup = try #require(autoStore.browserGroups.first)
    #expect(firstGroup.id == firstGroup.browser.id)

    #expect(autoStore.isGroupExpanded(firstGroup.id))
    autoStore.toggleGroupExpanded(firstGroup.id)
    #expect(!autoStore.isGroupExpanded(firstGroup.id))
    autoStore.toggleGroupExpanded(firstGroup.id)
    #expect(autoStore.isGroupExpanded(firstGroup.id))

    autoStore.searchText = "chrome"
    #expect(autoStore.hasActiveFilter)
    autoStore.clearFilters()
    #expect(!autoStore.hasActiveFilter)

    autoStore.selectAllCleanable()
    #expect(autoStore.areAllFilteredCleanableSelected)
    #expect(autoStore.selectedTotalBytes > 0)
    let firstCleanable = try #require(autoStore.cleanableFindings.first)
    autoStore.toggleSelection(for: firstCleanable)
    #expect(!autoStore.areAllFilteredCleanableSelected)
    autoStore.toggleSelection(for: firstCleanable)

    autoStore.requestCleanConfirmation()
    #expect(autoStore.frozenTotalBytes > 0)
    _ = autoStore.frozenPreservedCookies
    autoStore.cancelCleanConfirmation()

    autoStore.openWhitelistEditor()
    #expect(autoStore.isWhitelistSheetPresented)
    autoStore.lastNotice = "done"
    autoStore.lastError = "err"
    autoStore.dismissNotice()
    autoStore.dismissError()
    #expect(autoStore.lastNotice == nil)
    #expect(autoStore.lastError == nil)
  }

  /// 验证隐私扫描取消/异常错误回传、白名单移除抛错以及含保留白名单 Cookie 的部分清理警告横幅。
  @Test("PrivacyStore handles scan cancellation/error, whitelist remove error, and partial warning")
  func privacyStoreErrorsAndPartialCleanFeedback() async throws {
    let engine = ProgrammableProtectionEngine()
    let store = PrivacyStore(
      engine: engine, autoScanOnAppear: false, mutationBus: WorkspaceMutationBus()
    )

    engine.configure { $0.privacyScanError = CancellationError() }
    await store.refresh()
    #expect(store.lastError == nil)
    #expect(!store.isScanning)

    engine.configure { $0.privacyScanError = OhMyMacEngineError.operationFailed("db unreadable") }
    await store.refresh()
    #expect(store.lastError?.contains("db unreadable") == true)
    engine.configure { $0.privacyScanError = nil }

    engine.configure {
      $0.removeWhitelistDomainError = OhMyMacEngineError.operationFailed("disk locked")
    }
    await store.removeWhitelistDomain("github.com")
    #expect(store.whitelistError == "disk locked")
    engine.configure { $0.removeWhitelistDomainError = nil }

    let findingA = PrivacyFinding(
      id: "f:a", category: .browserCookies, browser: .chrome,
      title: "Chrome Cookies", subtitle: "sub", sizeBytes: 1_024, itemCount: 5,
      whitelistedCookieCount: 2
    )
    let findingB = PrivacyFinding(
      id: "f:b", category: .browserCache, browser: .arc,
      title: "Arc Cache", subtitle: "sub", sizeBytes: 2_048, itemCount: 4
    )
    engine.configure {
      $0.privacyCleanReportOverride = PrivacyCleanReport(
        outcomes: [
          PrivacyCleanOutcome(
            findingID: "f:a", succeeded: true, itemsRemoved: 5, preservedWhitelistedCookies: 2
          ),
          PrivacyCleanOutcome(findingID: "f:b", succeeded: false, skippedReason: "running"),
        ],
        cleanedCount: 1,
        skippedCount: 1,
        failedCount: 0,
        totalReclaimedBytes: 1_024
      )
    }
    let partialStore = PrivacyStore(
      engine: engine,
      initialReport: PrivacyScanReport(findings: [findingA, findingB]),
      autoScanOnAppear: false,
      mutationBus: WorkspaceMutationBus()
    )
    partialStore.selectAllCleanable()
    partialStore.requestCleanConfirmation()
    await partialStore.confirmClean()
    #expect(partialStore.noticeSeverity == .warning)
    #expect(partialStore.lastNotice != nil)
  }

  /// 验证 PrivacyStore 响应外部文件删除即时剪枝、锁定态事件队列延迟补刷与物理空缓存目录判定。
  @Test("PrivacyStore+Sync prunes removed paths, defers during lock, and checks empty cache dirs")
  func privacyStoreSyncPruningDeferredRefreshAndEmptyDirCheck() async throws {
    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-priv-cov-\(UUID().uuidString)", isDirectory: true)
    let emptyCacheDir = tempRoot.appendingPathComponent("empty-cache", isDirectory: true)
    let nonEmptyCacheDir = tempRoot.appendingPathComponent("nonempty-cache", isDirectory: true)
    try FileManager.default.createDirectory(at: emptyCacheDir, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: nonEmptyCacheDir, withIntermediateDirectories: true)
    try Data("keep".utf8).write(to: nonEmptyCacheDir.appendingPathComponent("blob.bin"))
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let emptyFinding = PrivacyFinding(
      id: "empty-dir", category: .browserCache, browser: .chrome,
      title: "Empty Cache", subtitle: "c", targetPath: emptyCacheDir.path,
      sizeBytes: 4_096, itemCount: 3
    )
    let nonEmptyFinding = PrivacyFinding(
      id: "nonempty-dir", category: .browserSession, browser: .arc,
      title: "NonEmpty Session", subtitle: "s", targetPath: nonEmptyCacheDir.path,
      sizeBytes: 2_048, itemCount: 2
    )
    let cleanReport = PrivacyCleanReport(
      outcomes: [
        PrivacyCleanOutcome(findingID: "empty-dir", succeeded: true, itemsRemoved: 3),
        PrivacyCleanOutcome(findingID: "nonempty-dir", succeeded: true, itemsRemoved: 1),
      ],
      cleanedCount: 2
    )
    let physical = PrivacyStore.resolvePhysicallyRemovedPaths(
      findings: [emptyFinding, nonEmptyFinding],
      cleanReport: cleanReport
    )
    #expect(physical == [WorkspacePathMatcher.normalize(emptyCacheDir.path)])

    #expect(PrivacyStore.matchesSupportedBrowser(bundleID: nil, processName: "Firefox"))
    #expect(!PrivacyStore.matchesSupportedBrowser(bundleID: nil, processName: "Notes"))

    let bus = WorkspaceMutationBus()
    let engine = ProgrammableProtectionEngine()
    let removableA = PrivacyFinding(
      id: "rem-a", category: .browserCache, browser: .chrome,
      title: "Cache A", subtitle: "c", targetPath: "/private/tmp/priv-cache-a",
      sizeBytes: 1_000, itemCount: 2
    )
    let removableB = PrivacyFinding(
      id: "rem-b", category: .systemRecentItems,
      title: "Recent B", subtitle: "r", targetPath: "/private/tmp/priv-recent-b",
      sizeBytes: 500, itemCount: 1
    )
    let store = PrivacyStore(
      engine: engine,
      initialReport: PrivacyScanReport(
        findings: [removableA, removableB], totalSizeBytes: 1_500, totalItemCount: 3
      ),
      autoScanOnAppear: false,
      mutationBus: bus
    )
    store.selectAllCleanable()
    bus.publish(
      .filesRemoved(
        source: .deepCleanup, itemIDs: [], paths: ["/tmp/priv-cache-a"], movedToTrash: true
      )
    )
    #expect(store.report?.findings.map(\.id) == ["rem-b"])
    #expect(store.selectedFindingIDs == ["rem-b"])
    #expect(store.totalSizeBytes == 500)

    store.requestCleanConfirmation()
    #expect(store.isMutationLocked)
    bus.publish(
      .filesRemoved(
        source: .spaceLens, itemIDs: [], paths: ["/tmp/priv-recent-b"], movedToTrash: true
      )
    )
    bus.publish(
      .processTerminated(
        source: .performance, pid: 777, bundleID: nil, processName: "Firefox"
      )
    )
    #expect(store.report?.findings.count == 1)
    let scansBeforeUnlock = engine.recordedPrivacyScans()

    store.cancelCleanConfirmation()
    for _ in 0..<50 where engine.recordedPrivacyScans() == scansBeforeUnlock {
      try await Task.sleep(for: .milliseconds(10))
    }
    #expect(engine.recordedPrivacyScans() == scansBeforeUnlock + 1)
  }

  /// 验证 ProtectionStore 折叠切换、自动加载、取消扫描、总线同步、访达定位回调及批量撤销保护拒绝。
  @Test("ProtectionStore group toggle, loadIfNeeded, cancelScan, bus sync, and revokeAll guards")
  func protectionStoreLifecycleSyncAndRevokeAllGuards() async {
    let bus = WorkspaceMutationBus()
    let engine = ProgrammableProtectionEngine()
    var revealedPath: String?
    let auditCounter = Mutex(0)
    let sampleReport = MockOhMyMacEngine.makeSampleGlobalAuditReport()
    let store = ProtectionStore(
      engine: engine,
      autoScanOnAppear: true,
      mutationBus: bus,
      auditProvider: {
        auditCounter.withLock { $0 += 1 }
        return sampleReport
      },
      revealFinderHandler: { path in revealedPath = path }
    )

    await store.loadIfNeeded()
    #expect(auditCounter.withLock { $0 } == 1)
    #expect(store.orphanGrantCount == sampleReport.orphanGrantCount)
    #expect(store.isUserDBRestricted == sampleReport.userDBRestricted)

    #expect(store.isGroupExpanded("g1"))
    store.toggleGroupExpanded("g1")
    #expect(!store.isGroupExpanded("g1"))
    store.toggleGroupExpanded("g1")
    #expect(store.isGroupExpanded("g1"))

    store.revealAppInFinder(path: "/Applications/Demo.app")
    #expect(revealedPath == "/Applications/Demo.app")

    store.cancelScan()
    #expect(!store.isScanning)

    store.lastNotice = "ok"
    store.lastError = "err"
    store.dismissNotice()
    store.dismissError()
    #expect(store.lastNotice == nil)
    #expect(store.lastError == nil)

    bus.publish(.tccPermissionsChanged(source: .protection, bundleID: "us.zoom.xos"))
    #expect(!store.needsTccRefresh)
    bus.publish(.tccPermissionsChanged(source: .software, bundleID: "us.zoom.xos"))
    #expect(store.needsTccRefresh)
    await store.refreshTccIfStale()
    #expect(!store.needsTccRefresh)
    #expect(auditCounter.withLock { $0 } == 2)

    bus.publish(
      .softwareChanged(
        uninstalledBundleIDs: ["us.zoom.xos"], removedPaths: [], resolvedUpdateCount: 0)
    )
    #expect(store.needsTccRefresh)
    await store.refreshTccIfStale()
    #expect(auditCounter.withLock { $0 } == 3)

    let appleApp = TccAppPermissionSummary(
      clientBundleID: "com.apple.Terminal", displayName: "Terminal", entries: [],
      allowedCount: 1, criticalCount: 1, isInstalled: true, codeSignStatus: .signedValid,
      isAppleSystemApp: true, isLeftoverOrphan: false, isUnsignedOrBrokenSignature: false,
      hasHighRiskCombo: false
    )
    let appleRevoked = await store.revokeAllPermissions(for: appleApp)
    #expect(appleRevoked == 0)
    #expect(store.lastError != nil)

    let emptyApp = TccAppPermissionSummary(
      clientBundleID: "com.demo.settingsonly", displayName: "SettingsOnly", entries: [],
      allowedCount: 1, criticalCount: 1, isInstalled: true, codeSignStatus: .signedValid,
      isAppleSystemApp: false, isLeftoverOrphan: false, isUnsignedOrBrokenSignature: false,
      hasHighRiskCombo: false
    )
    let emptyRevoked = await store.revokeAllPermissions(for: emptyApp)
    #expect(emptyRevoked == 0)
    #expect(store.lastError != nil)
  }
}
