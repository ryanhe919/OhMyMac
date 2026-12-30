// 补充验证非系统可执行路径分类、未知 TCC 服务兜底、重叠扫描防卡死、确认弹窗冻结快照与失败回执。

import Foundation
import OhMyMacCore
import Synchronization
import Testing

@testable import FeatureProtection

extension PermissionsAuditUnitTests {
  /// 验证 /usr/local 与 /opt/homebrew 可执行路径不会被误判为 Apple 系统应用，并校验未知服务兜底深链。
  @Test("Non-SIP executable paths and unknown future kTCCService rows classify accurately")
  func nonSipExecutablesAndUnknownServicesAuditCleanly() async throws {
    let fm = FileManager.default
    let binDir = fm.temporaryDirectory.standardizedFileURL
      .appendingPathComponent("omm-bin-\(UUID().uuidString)", isDirectory: true)
    try fm.createDirectory(at: binDir, withIntermediateDirectories: true)
    defer { try? fm.removeItem(at: binDir) }
    let existingTool = binDir.appendingPathComponent("custom-cli")
    try Data("#!/bin/sh\n".utf8).write(to: existingTool)

    let userSQL = """
      INSERT INTO access VALUES ('kTCCServiceMicrophone', '/usr/local/bin/deleted-cli', 1, 2, 1766550100);
      INSERT INTO access VALUES ('kTCCServiceCamera', '/opt/homebrew/bin/missing-tool', 1, 2, 1766550200);
      INSERT INTO access VALUES ('kTCCServiceMicrophone', '\(existingTool.path)', 1, 2, 1766550300);
      INSERT INTO access VALUES ('kTCCServiceBluetoothAlways', 'com.future.audioapp', 0, 2, 1766550400);
      """
    let sandbox = try SyntheticTccSandbox.create(userSQL: userSQL, systemSQL: nil)
    defer { sandbox.cleanup() }

    let report = await TccPermissionInspector.auditGlobal(
      installedSoftware: [],
      userDBPath: sandbox.userDBPath,
      systemDBPath: sandbox.systemDBPath,
      bundleInstallResolver: { _ in nil }
    )

    let deletedLocal = try #require(
      report.entries.first(where: { $0.clientBundleID == "/usr/local/bin/deleted-cli" })
    )
    #expect(!deletedLocal.isAppleSystemApp)
    #expect(deletedLocal.codeSignStatus == .unknown)
    #expect(!deletedLocal.isInstalled)
    #expect(deletedLocal.isLeftoverOrphan)
    #expect(!deletedLocal.canRevokeViaTccutil)

    let missingBrew = try #require(
      report.entries.first(where: { $0.clientBundleID == "/opt/homebrew/bin/missing-tool" })
    )
    #expect(!missingBrew.isAppleSystemApp)
    #expect(missingBrew.isLeftoverOrphan)
    #expect(!missingBrew.canRevokeViaTccutil)

    let liveCli = try #require(
      report.entries.first(where: { $0.clientBundleID == existingTool.path })
    )
    #expect(!liveCli.isAppleSystemApp)
    #expect(liveCli.isInstalled)
    #expect(!liveCli.isLeftoverOrphan)
    #expect(!liveCli.canRevokeViaTccutil)

    let unknownService = try #require(
      report.entries.first(where: { $0.service == "kTCCServiceBluetoothAlways" })
    )
    #expect(unknownService.riskLevel == .standard)
    #expect(!unknownService.canRevokeViaTccutil)
    #expect(
      unknownService.settingsURL?.absoluteString.contains("PrivacySecurity.extension") == true)
  }

  /// 验证扫描在途与撤销重叠时 isScanning 永不永久卡死且过期扫描不会覆盖最新撤销结果。
  @Test("Overlapping refresh and revocation never wedges isScanning or reverts state")
  func overlappingRefreshAndRevocationNeverWedgesScanning() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let staleScanGate = AsyncGate()
    let scanCounter = Mutex(0)

    let store = ProtectionStore(
      engine: engine,
      initialReport: MockOhMyMacEngine.makeSampleGlobalAuditReport(),
      autoScanOnAppear: false,
      mutationBus: WorkspaceMutationBus(),
      auditProvider: {
        let idx = scanCounter.withLock { current -> Int in
          current += 1
          return current
        }
        if idx == 1 {
          await staleScanGate.enterAndWait()
          return MockOhMyMacEngine.makeSampleGlobalAuditReport()
        }
        return await engine.auditGlobalTccPermissions()
      }
    )

    let initialAllowed = store.totalAllowedCount
    let refreshTask = Task { @MainActor in
      await store.refresh()
    }
    await staleScanGate.waitUntilArrived()
    #expect(store.isScanning)

    let zoomCam = try #require(
      store.report?.entries.first(where: {
        $0.clientBundleID == "us.zoom.xos" && $0.service == "kTCCServiceCamera"
      })
    )
    let revoked = await store.revokePermission(entry: zoomCam)
    #expect(revoked)
    #expect(!store.isScanning)
    #expect(!store.isRevoking)
    #expect(!store.hasActiveOperations)
    #expect(store.totalAllowedCount == initialAllowed - 1)

    await staleScanGate.release()
    await refreshTask.value
    #expect(!store.isScanning)
    #expect(!store.hasActiveOperations)
    #expect(store.totalAllowedCount == initialAllowed - 1)
  }

  /// 验证批量确认表单执行期间保持可见、拒绝取消、按服务去重并严格执行冻结快照。
  @Test(
    "Confirm sheet stays open during execution, blocks cancel, deduplicates scopes, and runs frozen snapshot"
  )
  func batchConfirmSheetLifecycleDedupAndFrozenSnapshot() async throws {
    let baseEngine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let gate = AsyncGate()
    let gatedEngine = GatedRevokeEngine(inner: baseEngine, gate: gate)

    let userCam = TccAuditEntry(
      clientBundleID: "com.dual.scope",
      clientDisplayName: "DualScopeApp",
      service: "kTCCServiceCamera",
      tccutilServiceName: "Camera",
      serviceDisplayName: "Camera",
      symbolName: "camera.fill",
      allowed: true,
      scope: .user,
      riskLevel: .high,
      settingsURL: nil,
      isInstalled: true,
      canRevokeViaTccutil: true
    )
    let systemCam = TccAuditEntry(
      clientBundleID: "com.dual.scope",
      clientDisplayName: "DualScopeApp",
      service: "kTCCServiceCamera",
      tccutilServiceName: "Camera",
      serviceDisplayName: "Camera",
      symbolName: "camera.fill",
      allowed: true,
      scope: .system,
      riskLevel: .high,
      settingsURL: nil,
      isInstalled: true,
      canRevokeViaTccutil: true
    )
    let initialReport = TccPermissionInspector.buildReport(entries: [userCam, systemCam])
    baseEngine.protectionMock.configure(entries: [userCam, systemCam])

    let store = ProtectionStore(
      engine: gatedEngine,
      initialReport: initialReport,
      autoScanOnAppear: false, mutationBus: WorkspaceMutationBus()
    )
    let dualApp = try #require(store.report?.byApplication.first)
    store.requestBatchRevoke(for: dualApp)
    let pending = try #require(store.pendingBatchRevoke)
    #expect(pending.revokableEntries.count == 1)
    #expect(pending.commandPreviews == ["/usr/bin/tccutil reset Camera com.dual.scope"])

    let confirmTask = Task { @MainActor in
      await store.confirmBatchRevoke()
    }
    await gate.waitUntilArrived()
    #expect(store.isRevoking)
    #expect(store.pendingBatchRevoke != nil)

    store.cancelBatchRevoke()
    #expect(store.pendingBatchRevoke != nil)

    await gate.release()
    await confirmTask.value
    #expect(!store.isRevoking)
    #expect(store.pendingBatchRevoke == nil)
    #expect(gatedEngine.calls.count == 1)
  }

  /// 验证部分失败、全部失败活动记录状态与混合系统设置独占项批量撤销提示文案。
  @Test(
    "Batch revocation reports partial/full failure reasons, records failed activities, and notes settings-only grants"
  )
  func batchFailureReasonsFailedActivityAndMixedSettingsOnlyNotice() async throws {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = ProtectionStore(
      engine: engine, autoScanOnAppear: false, mutationBus: WorkspaceMutationBus())
    await store.refresh()

    let surgeApp = try #require(
      store.report?.byApplication.first(where: { $0.clientBundleID == "com.nssurge.surge-mac" })
    )
    #expect(surgeApp.revokableEntries.count == 1)
    #expect(surgeApp.systemSettingsOnlyEntries.count == 1)
    store.requestBatchRevoke(for: surgeApp)
    await store.confirmBatchRevoke()
    let surgeNotice = try #require(store.lastNotice)
    #expect(surgeNotice.contains("1"))

    engine.protectionMock.setForcedFailureServices(["Camera"])
    let legacyApp = try #require(
      store.report?.byApplication.first(where: { $0.clientBundleID == "com.legacy.meetclient" })
    )
    let partialCount = await store.revokeAllPermissions(for: legacyApp)
    #expect(partialCount == 2)
    #expect(store.lastNotice != nil)
    #expect(store.lastError != nil)
    let partialActivities = try engine.listActivities(limit: 20, module: .protection)
    #expect(partialActivities.contains(where: { $0.status == .partial }))

    engine.protectionMock.setForcedFailureServices(["Accessibility", "AppleEvents", "Calendar"])
    let raycastApp = try #require(
      store.report?.byApplication.first(where: { $0.clientBundleID == "com.raycast.macos" })
    )
    let fullFailCount = await store.revokeAllPermissions(for: raycastApp)
    #expect(fullFailCount == 0)
    #expect(store.lastError != nil)
    let allActivities = try engine.listActivities(limit: 20, module: .protection)
    #expect(allActivities.contains(where: { $0.status == .failed }))
  }

  /// 验证跨视图筛选口径一致（过滤已拒绝条目）以及冷启动签名元数据叠加更新高危计数。
  @Test(
    "Cross-view filter parity excludes denied grants and cold-start signature enrichment updates risk counts"
  )
  func crossViewFilterParityAndColdStartSignatureEnrichment() async throws {
    let deniedCritical = TccAuditEntry(
      clientBundleID: "com.denied.critical",
      clientDisplayName: "DeniedCritical",
      service: "kTCCServiceScreenCapture",
      tccutilServiceName: "ScreenCapture",
      serviceDisplayName: "Screen Recording",
      symbolName: "rectangle.dashed.badge.record",
      allowed: false,
      scope: .system,
      riskLevel: .critical,
      settingsURL: nil,
      isInstalled: false,
      codeSignStatus: .signedValid,
      canRevokeViaTccutil: true
    )
    let unknownSignedApp = TccAuditEntry(
      clientBundleID: "com.cold.app",
      clientDisplayName: "ColdApp",
      service: "kTCCServiceCamera",
      tccutilServiceName: "Camera",
      serviceDisplayName: "Camera",
      symbolName: "camera.fill",
      allowed: true,
      scope: .user,
      riskLevel: .high,
      settingsURL: nil,
      isInstalled: true,
      installPath: "/Applications/ColdApp.app",
      codeSignStatus: .unknown,
      canRevokeViaTccutil: true
    )
    let baseReport = TccPermissionInspector.buildReport(entries: [deniedCritical, unknownSignedApp])
    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    let store = ProtectionStore(
      engine: engine,
      initialReport: baseReport,
      autoScanOnAppear: false, mutationBus: WorkspaceMutationBus()
    )

    store.filter = .highRisk
    #expect(store.filteredApplications.isEmpty)
    #expect(store.filteredServiceGroups.isEmpty)

    store.filter = .orphans
    #expect(store.filteredApplications.isEmpty)
    #expect(store.filteredServiceGroups.isEmpty)

    let enrichedSoftware = [
      SoftwareItem(
        id: "app:cold",
        name: "ColdApp",
        bundleID: "com.cold.app",
        source: .appBundle,
        installPath: "/Applications/ColdApp.app",
        codeSignStatus: .unsigned
      )
    ]
    let enrichedReport = TccPermissionInspector.applyingSoftwareSecurityMetadata(
      enrichedSoftware,
      to: baseReport
    )
    #expect(enrichedReport.unsignedAppCount == 1)
    #expect(enrichedReport.highRiskAppCount == 1)
  }
}
