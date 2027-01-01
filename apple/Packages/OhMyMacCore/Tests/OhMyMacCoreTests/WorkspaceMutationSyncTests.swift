// 验证跨模块变更总线、规范路径匹配器及文件已不存在三态移入废纸篓契约。

import Foundation
import Testing

@testable import OhMyMacCore

/// 验证跨模块路径标准化、父子目录包含匹配与文件不存在语义识别的单元测试套件。
@Suite("WorkspaceMutationSyncTests")
struct WorkspaceMutationSyncTests {
  /// 验证路径标准化会移除末尾斜杠并收敛 `/private/var` 与 `/private/tmp` 前缀差异。
  @Test("WorkspacePathMatcher normalizes /private prefixes and matches descendants")
  func pathMatcherNormalizesAndMatchesDescendants() {
    #expect(WorkspacePathMatcher.normalize("/private/tmp/a/b/") == "/tmp/a/b")
    #expect(WorkspacePathMatcher.normalize("/private/var/folders/x/") == "/var/folders/x")
    #expect(WorkspacePathMatcher.normalize("relative/path") == "")

    let removed = WorkspacePathMatcher.normalizeSet([
      "/Users/tester/Library/Caches/Google/Chrome/"
    ])
    #expect(
      WorkspacePathMatcher.matches(
        "/Users/tester/Library/Caches/Google/Chrome/Default/Cache",
        against: removed
      )
    )
    #expect(
      !WorkspacePathMatcher.matches(
        "/Users/tester/Library/Caches/Google/ChromeBeta",
        against: removed
      )
    )
  }

  /// 验证针对磁盘上已不存在文件执行安全移入废纸篓返回 `.alreadyGone` 且不抛出错误。
  @Test("moveToTrashReconcilingMissing classifies missing file as alreadyGone")
  func moveToTrashReconcilingMissingReturnsAlreadyGone() throws {
    let engine = MockOhMyMacEngine()
    let missingPath = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-missing-test-\(UUID().uuidString).tmp").path
    let outcome = try MacOSHostServices.moveToTrashReconcilingMissing(
      path: missingPath,
      validatedBy: engine
    )
    #expect(outcome == .alreadyGone)
  }

  /// 验证 `isFileNotFoundError` 准确识别 Cocoa、POSIX ENOENT 与 Rust 引擎文件缺失错误。
  @Test("isFileNotFoundError detects Cocoa, POSIX ENOENT, and engine missing messages")
  func detectsMissingFileErrorsAcrossDomains() {
    let cocoaErr = NSError(domain: NSCocoaErrorDomain, code: NSFileNoSuchFileError)
    let readMissingErr = NSError(domain: NSCocoaErrorDomain, code: NSFileReadNoSuchFileError)
    let posixErr = NSError(domain: NSPOSIXErrorDomain, code: Int(ENOENT))
    let permErr = NSError(domain: NSPOSIXErrorDomain, code: Int(EACCES))
    let engineMissing = OhMyMacEngineError.invalidArgument("威胁文件已不存在或已被移除")

    #expect(MacOSHostServices.isFileNotFoundError(cocoaErr))
    #expect(MacOSHostServices.isFileNotFoundError(readMissingErr))
    #expect(MacOSHostServices.isFileNotFoundError(posixErr))
    #expect(MacOSHostServices.isFileNotFoundError(engineMissing))
    #expect(!MacOSHostServices.isFileNotFoundError(permErr))
  }

  /// 验证主线程变更总线同步广播事件并在宿主释放后自动回收订阅。
  @Test("WorkspaceMutationBus delivers events synchronously and prunes released observers")
  @MainActor
  func mutationBusSyncDeliveryAndCleanup() {
    let bus = WorkspaceMutationBus()
    var received: [WorkspaceMutationEvent] = []
    var owner: NSObject? = NSObject()
    if let strongOwner = owner {
      bus.subscribe(owner: strongOwner) { event in
        received.append(event)
      }
    }

    bus.publish(
      .filesRemoved(
        source: .smartCare,
        itemIDs: ["item-1"],
        paths: ["/tmp/demo"],
        movedToTrash: true
      )
    )
    #expect(received.count == 1)

    owner = nil
    bus.publish(.backgroundSmartCareScanCompleted)
    #expect(received.count == 1)
  }

  /// 验证新增跨模块变更事件枚举值以及云盘安全驱逐与残留移除单一真源模型谓词。
  @Test("New WorkspaceMutationEvent cases and canonical model eligibility predicates work cleanly")
  @MainActor
  func foundationContractsAndModelPredicates() {
    let bus = WorkspaceMutationBus()
    var events: [WorkspaceMutationEvent] = []
    let owner = NSObject()
    bus.subscribe(owner: owner) { events.append($0) }

    let expected: [WorkspaceMutationEvent] = [
      .ignoreRulesUpdated(
        source: .settings,
        scope: .cleanup,
        addedTargets: ["/tmp/a"],
        removedTargets: ["/tmp/b"]
      ),
      .volumeEjected(source: .menuBar, mountPaths: ["/Volumes/StudioSSD"]),
      .processTerminated(
        source: .performance,
        pid: 4242,
        bundleID: "com.example.demo",
        processName: "Demo"
      ),
      .remoteCloudChanged(source: .cloud, provider: .googleDrive, trashedCount: 3),
      .softwareUpdatesSynced(installedCount: 143, outdatedCount: 3),
    ]
    for event in expected {
      bus.publish(event)
    }
    #expect(events == expected)

    let evictableCloud = CloudStorageItem(
      id: "c1", provider: .iCloudDrive, displayName: "a.mov", path: "/tmp/a.mov",
      relativePath: "a.mov", logicalBytes: 100, physicalBytes: 100, isDataless: false,
      supportsSafeEviction: true
    )
    let datalessCloud = CloudStorageItem(
      id: "c2", provider: .iCloudDrive, displayName: "b.mov", path: "/tmp/b.mov",
      relativePath: "b.mov", logicalBytes: 100, physicalBytes: 0, isDataless: true,
      supportsSafeEviction: true
    )
    let nonEvictableCloud = CloudStorageItem(
      id: "c3", provider: .googleDrive, displayName: "c.mov", path: "/tmp/c.mov",
      relativePath: "c.mov", logicalBytes: 100, physicalBytes: 100, isDataless: false,
      supportsSafeEviction: false
    )
    #expect(evictableCloud.canSafelyEvict)
    #expect(!datalessCloud.canSafelyEvict)
    #expect(!nonEvictableCloud.canSafelyEvict)

    let normalLeftover = AssociatedArtifact(
      id: "a1", path: "/tmp/cache", displayName: "cache", sizeBytes: 10,
      confidence: .exact, category: .cache, reason: "exact",
      isProtected: false, requiresAdmin: false
    )
    let appBinary = AssociatedArtifact(
      id: "a2", path: "/Applications/Demo.app", displayName: "Demo.app", sizeBytes: 10,
      confidence: .exact, category: .appBinary, reason: "binary",
      isProtected: false, requiresAdmin: false
    )
    let protectedLeftover = AssociatedArtifact(
      id: "a3", path: "/tmp/protected", displayName: "prot", sizeBytes: 10,
      confidence: .exact, category: .preferences, reason: "prot",
      isProtected: true, requiresAdmin: false
    )
    let adminLeftover = AssociatedArtifact(
      id: "a4", path: "/Library/LaunchDaemons/x.plist", displayName: "x.plist", sizeBytes: 10,
      confidence: .exact, category: .launchAgent, reason: "admin",
      isProtected: false, requiresAdmin: true
    )
    #expect(normalLeftover.isSelectableForLeftoverRemoval)
    #expect(!appBinary.isSelectableForLeftoverRemoval)
    #expect(!protectedLeftover.isSelectableForLeftoverRemoval)
    #expect(!adminLeftover.isSelectableForLeftoverRemoval)
  }

  /// 验证模拟引擎同步权威软件更新数后同时更新报告卡片、健康评分因子与智能助手建议。
  @Test(
    "MockOhMyMacEngine syncSmartCareSoftwareUpdates updates report card, score, and recommendations"
  )
  func mockEngineSyncsAuthoritativeSoftwareUpdates() async throws {
    let engine = MockOhMyMacEngine()
    let updated = try #require(
      try await engine.syncSmartCareSoftwareUpdates(
        installedCount: 143,
        outdatedIDs: ["brew:cask:orbstack", "app:/Applications/Cursor.app", "mas:497799835"]
      )
    )
    let card = try #require(updated.cards.first { $0.dimension == .update })
    #expect(card.issueCount == 3)
    #expect(card.detail.contains("已盘点 143 项软件资产"))
    #expect(updated.recommendations.contains { $0.id == "rec:software_updates" })

    let cleared = try #require(
      try await engine.syncSmartCareSoftwareUpdates(installedCount: 143, outdatedIDs: [])
    )
    let cleanCard = try #require(cleared.cards.first { $0.dimension == .update })
    #expect(cleanCard.status == .clean)
    #expect(cleanCard.issueCount == 0)
    #expect(!cleared.recommendations.contains { $0.id == "rec:software_updates" })
  }
}
