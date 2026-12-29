// 覆盖 FeatureCloudEmail AI 安全驱逐筛选、云盘驱逐对账顺序、路径规范化、总线排队与远端/邮箱同步的回归测试。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureCloudEmail

/// 覆盖 Wave 2 云盘与邮箱安全筛选、驱逐对账顺序、路径规范化与跨模块同步的回归测试套件。
@MainActor
@Suite("Regression: FeatureCloudEmail Sync & Safety")
struct CloudEmailWave2RegressionTests {
  /// 构造注入 AlwaysSafeCloudAIService 与隔离总线的测试用 AI 协调器。
  private static func makeSafeAICoordinator(bus: WorkspaceMutationBus) -> AIReviewCoordinator {
    let credStore = InMemoryAICredentialStore(apiKeys: [
      .openAIAPI: AIAPIKeyCredential(
        apiKey: "sk-test-cloud-w2-123456",
        updatedAtEpochSecs: 1_775_000_000
      )
    ])
    return AIReviewCoordinator(
      configStore: InMemoryAIProviderConfigStore(),
      credentialStore: credStore,
      codexOAuthClient: OpenAICodexOAuthClient(credentialStore: credStore),
      service: AlwaysSafeCloudAIService(),
      mutationBus: bus
    )
  }

  /// 构造隔离的本地 iCloudDrive 测试沙盒目录并返回路径元组。
  private static func makeIsolatedSandbox() throws -> (
    root: URL, iCloudRoot: URL, cloudDocs: URL, cloudStorage: URL
  ) {
    let rawRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-cloud-w2-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: rawRoot, withIntermediateDirectories: true)
    let root = rawRoot.resolvingSymlinksInPath()
    let iCloudRoot = root.appendingPathComponent("Library/Mobile Documents", isDirectory: true)
    let cloudDocs = iCloudRoot.appendingPathComponent("com~apple~CloudDocs", isDirectory: true)
    let cloudStorage = root.appendingPathComponent("Library/CloudStorage", isDirectory: true)
    try FileManager.default.createDirectory(at: cloudDocs, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: cloudStorage, withIntermediateDirectories: true)
    return (root, iCloudRoot, cloudDocs, cloudStorage)
  }

  /// 验证 AI 一键勾选安全项绝不选中 Google Drive/OneDrive/Dropbox 等不支持安全驱逐的非 iCloud FileProvider 条目。
  @Test("AI safe selection never selects non-iCloud FileProvider items even when marked safe")
  func aiSafeSelectionExcludesNonICloudProviders() async {
    let iCloudItem = CloudStorageItem(
      id: "lc-icloud",
      provider: .iCloudDrive,
      displayName: "Video.mov",
      path: "/Users/demo/Library/Mobile Documents/com~apple~CloudDocs/Video.mov",
      relativePath: "Video.mov",
      logicalBytes: 100_000_000,
      physicalBytes: 100_000_000,
      isDataless: false,
      supportsSafeEviction: true
    )
    let googleDriveItem = CloudStorageItem(
      id: "lc-gdrive",
      provider: .googleDrive,
      displayName: "Deck.pdf",
      path: "/Users/demo/Library/CloudStorage/GoogleDrive-a/My Drive/Deck.pdf",
      relativePath: "My Drive/Deck.pdf",
      logicalBytes: 50_000_000,
      physicalBytes: 50_000_000,
      isDataless: false,
      supportsSafeEviction: false
    )
    let dropboxItem = CloudStorageItem(
      id: "lc-dropbox",
      provider: .dropbox,
      displayName: "Archive.zip",
      path: "/Users/demo/Library/CloudStorage/Dropbox/Archive.zip",
      relativePath: "Archive.zip",
      logicalBytes: 80_000_000,
      physicalBytes: 80_000_000,
      isDataless: false,
      supportsSafeEviction: false
    )

    let bus = WorkspaceMutationBus()
    let coordinator = Self.makeSafeAICoordinator(bus: bus)
    let items = [iCloudItem, googleDriveItem, dropboxItem]
    let inputs = items.map { CloudEmailAIReviewSupport.makeLocalCloudItemInput($0) }
    _ = await coordinator.review(domain: .cloudAndEmail, items: inputs)

    let safeIDs = CloudEmailAIReviewSupport.safeSelectableLocalCloudItemIDs(
      from: items,
      safetyChecksByPath: [:],
      coordinator: coordinator
    )
    #expect(safeIDs == [iCloudItem.id])
    #expect(!safeIDs.contains(googleDriveItem.id))
    #expect(!safeIDs.contains(dropboxItem.id))
  }

  /// 验证本地云盘驱逐先等待 reconcileEvictedCloudPaths 完成再发布 cloudFilesEvicted 与 activityRecorded 事件。
  @Test("Eviction awaits Rust reconcileEvictedCloudPaths before publishing cloudFilesEvicted and activityRecorded")
  func evictionReconcilesBeforePublishingBusEvent() async throws {
    let sandbox = try Self.makeIsolatedSandbox()
    defer { try? FileManager.default.removeItem(at: sandbox.root) }

    let okFile = sandbox.cloudDocs.appendingPathComponent("EvictMe.mov")
    try Data(repeating: 0x22, count: 16_384).write(to: okFile)
    let okItem = CloudStorageItem(
      id: "ev-ok",
      provider: .iCloudDrive,
      displayName: "EvictMe.mov",
      path: okFile.path,
      relativePath: "EvictMe.mov",
      logicalBytes: 16_384,
      physicalBytes: 16_384,
      isDataless: false,
      supportsSafeEviction: true
    )
    let report = CloudScanReport(
      providers: [
        CloudProviderSummary(
          provider: .iCloudDrive,
          displayName: "iCloud Drive",
          mountPath: sandbox.cloudDocs.path,
          downloadedFileCount: 1,
          localPhysicalBytes: 16_384,
          totalLogicalBytes: 16_384,
          supportsSafeEviction: true
        )
      ],
      items: [okItem],
      totalLocalPhysicalBytes: 16_384,
      totalDownloadedFiles: 1
    )

    let timeline = CloudTimelineRecorder()
    let engine = CloudRegressionEngine(timeline: timeline)
    let bus = WorkspaceMutationBus()
    let token = bus.subscribe(owner: timeline) { event in timeline.recordEvent(event) }
    defer { bus.unsubscribe(token) }

    let service = ICloudEvictionService(
      engine: engine,
      controller: StoreTestUbiquitousController(),
      iCloudRootURL: sandbox.iCloudRoot,
      cloudStorageRootURL: sandbox.cloudStorage
    )
    let store = CloudCleanupStore(
      engine: engine,
      evictionService: service,
      initialReport: report,
      autoScanOnAppear: false,
      mutationBus: bus
    )

    await store.requestEvictConfirmation(for: [okItem])
    await store.executeConfirmedEviction()

    let reconcileIdx = try #require(timeline.recordedSteps.firstIndex(of: "reconcile:evicted"))
    let busEvictIdx = try #require(timeline.recordedSteps.firstIndex(of: "bus:cloudFilesEvicted"))
    #expect(reconcileIdx < busEvictIdx)
    #expect(timeline.recordedEvents.contains(.activityRecorded(source: .cloud)))
    #expect(engine.recordedEvictedBatches.count == 1)
  }

  /// 验证零成功驱逐混含已消失与受阻条目时从确认弹窗剪枝已消失行、展示受阻原因并发布活动记录事件。
  @Test("Zero-evicted mixed missing and blocked result prunes missing rows from open confirmation sheet")
  func evictionMixedMissingAndBlockedPrunesConfirmationSheet() async throws {
    let blockedItem = CloudStorageItem(
      id: "ev-blocked",
      provider: .iCloudDrive,
      displayName: "Blocked.key",
      path: "/Users/demo/Library/Mobile Documents/com~apple~CloudDocs/Blocked.key",
      relativePath: "Blocked.key",
      logicalBytes: 16_384,
      physicalBytes: 16_384,
      isDataless: false,
      supportsSafeEviction: true
    )
    let goneItem = CloudStorageItem(
      id: "ev-gone",
      provider: .iCloudDrive,
      displayName: "Gone.zip",
      path: "/Users/demo/Library/Mobile Documents/com~apple~CloudDocs/Gone.zip",
      relativePath: "Gone.zip",
      logicalBytes: 16_384,
      physicalBytes: 16_384,
      isDataless: false,
      supportsSafeEviction: true
    )

    let timeline = CloudTimelineRecorder()
    let engine = CloudRegressionEngine(timeline: timeline)
    let bus = WorkspaceMutationBus()
    let token = bus.subscribe(owner: timeline) { event in timeline.recordEvent(event) }
    defer { bus.unsubscribe(token) }

    let store = CloudCleanupStore(
      engine: engine,
      initialReport: CloudScanReport(items: [blockedItem, goneItem]),
      autoScanOnAppear: false,
      mutationBus: bus
    )
    store.pendingEvictConfirmation = CloudEvictConfirmation(rows: [
      CloudEvictionPreflightRow(
        item: goneItem,
        check: CloudEvictionSafetyCheck(path: goneItem.path, canEvict: true, physicalBytes: 16_384)
      ),
      CloudEvictionPreflightRow(
        item: blockedItem,
        check: CloudEvictionSafetyCheck(
          path: blockedItem.path, canEvict: true, physicalBytes: 16_384
        )
      ),
    ])
    let mixedReport = CloudEvictReport(
      outcomes: [
        CloudEvictItemOutcome(path: goneItem.path, succeeded: false, blockedReason: .missingFile),
        CloudEvictItemOutcome(path: blockedItem.path, succeeded: false, blockedReason: .notUploaded),
      ],
      evictedCount: 0,
      blockedCount: 1,
      failedCount: 0,
      alreadyGoneCount: 1
    )

    await store.applyEvictExecutionResult(mixedReport)

    let remaining = try #require(store.pendingEvictConfirmation)
    #expect(remaining.rows.map(\.item.id) == [blockedItem.id])
    #expect(store.sheetErrorMessage == CloudEvictBlockReason.notUploaded.localizedDescription)
    #expect(timeline.recordedEvents.contains(.activityRecorded(source: .cloud)))
  }

  /// 验证本地云盘更新支持 `/private/var` 路径标准化、扫描期排队外部删除并响应远端云盘同步事件。
  @Test("Local cloud normalizes /private/var paths, queues filesRemoved during scan, and handles remoteCloudChanged")
  func pathNormalizationScanQueueAndRemoteCloudSync() async {
    let mount = "/private/var/tmp/CloudStorage/GoogleDrive-work/"
    let filePath = "/private/var/tmp/CloudStorage/GoogleDrive-work/My Drive/Deck.zip"
    let gdItem = CloudStorageItem(
      id: "gd-norm-1",
      provider: .googleDrive,
      displayName: "Deck.zip",
      path: filePath,
      relativePath: "My Drive/Deck.zip",
      logicalBytes: 20_000,
      physicalBytes: 20_000,
      isDataless: false
    )
    let gdReport = CloudScanReport(
      providers: [
        CloudProviderSummary(
          provider: .googleDrive,
          displayName: "Google Drive",
          mountPath: mount,
          downloadedFileCount: 1,
          localPhysicalBytes: 20_000,
          totalLogicalBytes: 20_000
        )
      ],
      items: [gdItem],
      totalLocalPhysicalBytes: 20_000,
      totalDownloadedFiles: 1
    )

    let engine = CloudRegressionEngine()
    let bus = WorkspaceMutationBus()
    let store = CloudCleanupStore(
      engine: engine,
      initialWorkspaceMode: .cloudDirect,
      initialReport: gdReport,
      autoScanOnAppear: false,
      mutationBus: bus
    )

    store.applyRemovedPathsLocally(["/var/tmp/CloudStorage/GoogleDrive-work/My Drive/Deck.zip/"])
    #expect(store.report?.items.isEmpty == true)
    #expect(store.providers[0].downloadedFileCount == 0)
    #expect(store.providers[0].localPhysicalBytes == 0)

    engine.configureScan(report: gdReport, hold: true)
    store.workspaceMode = .localDrives
    let refreshTask = Task { @MainActor in
      await store.refresh()
    }
    await engine.waitForScanStart()
    #expect(store.isScanning)

    bus.publish(
      .filesRemoved(
        source: .deepCleanup,
        itemIDs: [],
        paths: ["/var/tmp/CloudStorage/GoogleDrive-work/My Drive/Deck.zip"],
        movedToTrash: true
      )
    )
    engine.releaseHeldScan()
    await refreshTask.value
    #expect(store.report?.items.isEmpty == true)

    store.workspaceMode = .cloudDirect
    engine.configureScan(report: gdReport, hold: false)
    let scansBefore = engine.recordedScanCalls
    bus.publish(.remoteCloudChanged(source: .cloud, provider: .googleDrive, trashedCount: 2))
    #expect(store.needsLocalSyncRefresh)
    #expect(engine.recordedScanCalls == scansBefore)

    store.workspaceMode = .localDrives
    store.refreshIfStale()
    for _ in 0..<25 where store.isScanning {
      await Task.yield()
    }
    #expect(!store.needsLocalSyncRefresh)
    #expect(engine.recordedScanCalls == scansBefore + 1)
  }

  /// 验证 RemoteCloudStore 与 MailCleanupStore 接入共享总线并广播活动/云端变更，且账号解绑清空关联 AI 复核结论。
  @Test("RemoteCloudStore and MailCleanupStore broadcast bus events and clear AI verdicts on disconnect")
  func remoteAndMailBusWiringAndDisconnectAICleanup() async throws {
    let baseEngine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let bus = WorkspaceMutationBus()
    let timeline = CloudTimelineRecorder()
    let token = bus.subscribe(owner: timeline) { event in timeline.recordEvent(event) }
    defer { bus.unsubscribe(token) }

    let aiCoordinator = Self.makeSafeAICoordinator(bus: bus)
    let cloudStore = CloudCleanupStore(
      engine: baseEngine,
      autoScanOnAppear: false,
      mutationBus: bus
    )
    let remoteStore = cloudStore.remoteStore
    let mailStore = cloudStore.mailStore
    await remoteStore.refreshAccounts()
    await mailStore.refreshAccounts()

    let gdriveFile = try #require(
      remoteStore.filteredLargeFiles.first { $0.provider == .googleDrive }
    )
    let remoteInput = CloudEmailAIReviewSupport.makeRemoteFileInput(gdriveFile)
    _ = await aiCoordinator.review(domain: .cloudAndEmail, items: [remoteInput])
    #expect(aiCoordinator.verdict(for: remoteInput.id, in: .cloudAndEmail) != nil)

    timeline.clear()
    remoteStore.requestMoveToCloudTrash(for: [gdriveFile])
    await remoteStore.executeConfirmedMoveToCloudTrash()
    #expect(timeline.recordedEvents.contains(.activityRecorded(source: .cloud)))
    #expect(
      timeline.recordedEvents.contains(
        .remoteCloudChanged(source: .cloud, provider: .googleDrive, trashedCount: 1)
      )
    )
    #expect(aiCoordinator.verdict(for: remoteInput.id, in: .cloudAndEmail) == nil)

    _ = await aiCoordinator.review(domain: .cloudAndEmail, items: [remoteInput])
    var remoteWipeCallbacks = 0
    remoteStore.onAccountWiped = { remoteWipeCallbacks += 1 }
    timeline.clear()
    remoteStore.requestDisconnect(provider: .googleDrive)
    await remoteStore.confirmDisconnectAndRevoke()
    #expect(remoteWipeCallbacks == 1)
    #expect(
      timeline.recordedEvents.contains(
        .remoteCloudChanged(source: .cloud, provider: .googleDrive, trashedCount: 0)
      )
    )
    #expect(aiCoordinator.verdict(for: remoteInput.id, in: .cloudAndEmail) == nil)

    mailStore.selectedCategory = .oldPromotions
    let promoRow = try #require(
      mailStore.filteredSenderGroups.first { $0.group.supportsOneClickUnsubscribe }
    )
    let unsubTarget = try #require(promoRow.group.unsubscribeTarget)
    timeline.clear()
    mailStore.requestUnsubscribeConfirmation(
      accountID: promoRow.accountID,
      senderEmail: promoRow.group.senderEmail,
      senderName: promoRow.group.senderName,
      target: unsubTarget
    )
    await mailStore.executeConfirmedUnsubscribe()
    #expect(timeline.recordedEvents.contains(.activityRecorded(source: .cloud)))

    timeline.clear()
    mailStore.toggleSenderSelection(promoRow)
    mailStore.requestCleanupConfirmation(action: .archive)
    await mailStore.executeConfirmedCleanup()
    #expect(timeline.recordedEvents.contains(.activityRecorded(source: .cloud)))

    let mailInput = CloudEmailAIReviewSupport.makeMailSenderGroupInput(promoRow)
    _ = await aiCoordinator.review(domain: .cloudAndEmail, items: [mailInput])
    #expect(aiCoordinator.verdict(for: mailInput.id, in: .cloudAndEmail) != nil)
    mailStore.onAccountWiped = { aiCoordinator.clearVerdicts(in: .cloudAndEmail) }
    let account = try #require(mailStore.accounts.first)
    mailStore.requestDisconnect(account: account)
    await mailStore.confirmDisconnectAndWipe()
    #expect(aiCoordinator.verdict(for: mailInput.id, in: .cloudAndEmail) == nil)
  }
}
