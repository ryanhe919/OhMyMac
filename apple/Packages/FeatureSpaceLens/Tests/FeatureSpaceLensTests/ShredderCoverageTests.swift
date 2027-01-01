// 覆盖文件粉碎机统计属性、重新预检、解锁移除清空、已消失对账、全量失败、Rust 取消文案与卷弹出同步单元测试。

import Foundation
import OhMyMacCore
import Testing

@testable import FeatureSpaceLens

/// 覆盖 ShredderStore 与 ShredderStore+Sync 边界、异常与跨模块卷弹出同步的单元测试套件。
@MainActor
@Suite("Coverage: FeatureSpaceLens Shredder Store & Sync Boundaries")
struct ShredderCoverageTests {
  /// 验证允许字节统计、冻结统计、进度比例归一化、覆写模式切换、单条移除、清空与确认弹窗关闭。
  @Test("ShredderStore computed metrics, progress clamping, mode switch, remove, and clear")
  func shredderComputedMetricsAndUnlockedControls() {
    let lockedTarget = ShredTargetInspection(
      path: "/Users/demo/locked.bin",
      name: "locked.bin",
      kind: .file,
      sizeBytes: 4_096,
      itemCount: 1,
      isUserImmutable: true,
      occupyingProcesses: ["Preview"],
      safety: .allowed
    )
    let normalTarget = ShredTargetInspection(
      path: "/Users/demo/normal.bin",
      name: "normal.bin",
      kind: .file,
      sizeBytes: 1_024,
      itemCount: 1,
      safety: .allowed
    )
    let store = ShredderStore(
      engine: ProgrammableSpaceLensEngine(),
      initialTargets: [lockedTarget, normalTarget],
      mutationBus: WorkspaceMutationBus()
    )

    #expect(store.totalAllowedBytes == 5_120)
    #expect(store.confirmedTotalBytes == 5_120)
    #expect(store.confirmedLockedCount == 1)
    #expect(store.confirmedInUseCount == 1)

    #expect(store.shredProgressFraction == 0.12)
    store.shredProgress = ScanProgressEvent(
      stage: "s", message: "m", completedSteps: 0, totalSteps: 0, discoveredCount: 0
    )
    #expect(store.shredProgressFraction == 0.12)
    store.shredProgress = ScanProgressEvent(
      stage: "s", message: "m", completedSteps: 1, totalSteps: 100, discoveredCount: 0
    )
    #expect(store.shredProgressFraction == 0.05)
    store.shredProgress = ScanProgressEvent(
      stage: "s", message: "m", completedSteps: 150, totalSteps: 100, discoveredCount: 0
    )
    #expect(store.shredProgressFraction == 1.0)

    store.setOverwriteMode(.threePassRandom)
    #expect(store.overwriteMode == .threePassRandom)

    store.requestShredConfirmation()
    #expect(store.confirmedTotalBytes == 5_120)
    store.apfsDisclaimerAcknowledged = true
    store.confirmationInput = "SHRED"
    store.dismissConfirmationSheet()
    #expect(!store.isConfirmSheetPresented)
    #expect(store.confirmedTargetsSnapshot.isEmpty)
    #expect(!store.apfsDisclaimerAcknowledged)
    #expect(store.confirmationInput.isEmpty)

    store.lastItemErrorsByPath[WorkspacePathMatcher.normalize(lockedTarget.path)] = "EPERM"
    store.removeTarget(path: lockedTarget.path)
    #expect(store.targets.map(\.path) == [normalTarget.path])
    #expect(store.lastItemErrorsByPath.isEmpty)

    store.noticeMessage = "old"
    store.errorMessage = "err"
    store.outcomeBannerSeverity = .error
    store.clearTargets()
    #expect(store.targets.isEmpty)
    #expect(store.noticeMessage == nil)
    #expect(store.errorMessage == nil)
    #expect(store.outcomeBannerSeverity == .success)
  }

  /// 验证预检失败抛错、列表全量重新预检（成功/失败/空表）及同规范路径合并覆盖更新。
  @Test("ShredderStore addPaths error, recheckAllTargets success/error, and in-place merge")
  func shredderInspectionRecheckAndMerge() async {
    let engine = ProgrammableSpaceLensEngine()
    let store = ShredderStore(engine: engine, mutationBus: WorkspaceMutationBus())

    await store.recheckAllTargets()
    #expect(store.targets.isEmpty)

    engine.configure { $0.inspectShredError = OhMyMacEngineError.operationFailed("inspect boom") }
    await store.addPaths(["/Users/demo/secret.txt"])
    #expect(store.errorMessage == "inspect boom")
    engine.configure { $0.inspectShredError = nil }

    let initialItem = ShredTargetInspection(
      path: "/Users/demo/secret.txt",
      name: "secret.txt",
      kind: .file,
      sizeBytes: 256,
      safety: .allowed
    )
    let updatedItem = ShredTargetInspection(
      path: "/Users/demo/secret.txt",
      name: "secret.txt",
      kind: .file,
      sizeBytes: 512,
      isUserImmutable: true,
      safety: .allowed
    )
    engine.configure {
      $0.inspectShredOverride = ShredPlanReport(
        targets: [initialItem, updatedItem],
        allowedCount: 2,
        blockedCount: 0,
        totalAllowedBytes: 768,
        apfsCowNotice: "Custom APFS Notice"
      )
    }
    await store.addPaths(["/Users/demo/secret.txt"])
    #expect(store.targets.count == 1)
    #expect(store.targets.first?.sizeBytes == 512)
    #expect(store.apfsCowNotice == "Custom APFS Notice")

    store.lastItemErrorsByPath["/Users/demo/secret.txt"] = "stale"
    await store.recheckAllTargets()
    #expect(store.lastItemErrorsByPath.isEmpty)
    #expect(store.targets.count == 2)

    engine.configure {
      $0.inspectShredError = OhMyMacEngineError.operationFailed("recheck failed")
    }
    await store.recheckAllTargets()
    #expect(store.errorMessage == "recheck failed")
  }

  /// 验证粉碎回执中的全部已不存在对账与解锁成功横幅后缀。
  @Test("ShredderStore+Sync reconciles alreadyGone-only batch and appends unlocked suffix")
  func shredderSyncAlreadyGoneAndUnlockedSuffix() async {
    let bus = WorkspaceMutationBus()
    let engine = ProgrammableSpaceLensEngine()
    let targetA = ShredTargetInspection(
      path: "/Volumes/USB/a.bin", name: "a.bin", kind: .file, sizeBytes: 1_024,
      isUserImmutable: true, safety: .allowed
    )

    let alreadyGoneStore = ShredderStore(
      engine: engine, initialTargets: [targetA], mutationBus: bus
    )
    engine.configure {
      $0.executeShredOverride = .success(
        ShredExecutionReport(
          outcomes: [
            ShredItemOutcome(
              path: targetA.path, succeeded: false, bytesShredded: 0,
              error: "No such file or directory"
            )
          ],
          shreddedCount: 0, failedCount: 1, totalShreddedBytes: 0
        )
      )
    }
    let recBefore = engine.recordedReconcileCalls()
    alreadyGoneStore.requestShredConfirmation()
    alreadyGoneStore.apfsDisclaimerAcknowledged = true
    alreadyGoneStore.confirmationInput = "SHRED"
    await alreadyGoneStore.executeConfirmedShred()
    #expect(alreadyGoneStore.targets.isEmpty)
    #expect(alreadyGoneStore.outcomeBannerSeverity == .success)
    #expect(alreadyGoneStore.noticeMessage == L10n.tr("sync.alreadyGone.only", Int64(1)))
    #expect(engine.recordedReconcileCalls() == recBefore + 1)

    let unlockedStore = ShredderStore(
      engine: engine, initialTargets: [targetA], mutationBus: bus
    )
    engine.configure {
      $0.executeShredOverride = .success(
        ShredExecutionReport(
          outcomes: [
            ShredItemOutcome(
              path: targetA.path, succeeded: true, bytesShredded: 1_024,
              unlockedImmutable: true
            )
          ],
          shreddedCount: 1, failedCount: 0, totalShreddedBytes: 1_024
        )
      )
    }
    unlockedStore.requestShredConfirmation()
    unlockedStore.apfsDisclaimerAcknowledged = true
    unlockedStore.confirmationInput = "SHRED"
    await unlockedStore.executeConfirmedShred()
    #expect(unlockedStore.outcomeBannerSeverity == .success)
    #expect(unlockedStore.noticeMessage != nil)
  }

  /// 验证粉碎全量失败回执、引擎抛错、Rust 取消文案识别与外置卷弹出列表裁剪。
  @Test("ShredderStore+Sync handles total failure, engine throw, Rust cancel, and volume eject")
  func shredderSyncFailureThrowRustCancelAndVolumeEject() async {
    let bus = WorkspaceMutationBus()
    let engine = ProgrammableSpaceLensEngine()
    let targetA = ShredTargetInspection(
      path: "/Volumes/USB/a.bin", name: "a.bin", kind: .file, sizeBytes: 1_024, safety: .allowed
    )
    let targetB = ShredTargetInspection(
      path: "/Volumes/USB/b.bin", name: "b.bin", kind: .file, sizeBytes: 2_048, safety: .allowed
    )

    let allFailedStore = ShredderStore(
      engine: engine, initialTargets: [targetB], mutationBus: bus
    )
    engine.configure {
      $0.executeShredOverride = .success(
        ShredExecutionReport(
          outcomes: [
            ShredItemOutcome(
              path: targetB.path, succeeded: false, bytesShredded: 0, error: "EIO write error"
            )
          ],
          shreddedCount: 0, failedCount: 1, totalShreddedBytes: 0
        )
      )
    }
    allFailedStore.requestShredConfirmation()
    allFailedStore.apfsDisclaimerAcknowledged = true
    allFailedStore.confirmationInput = "SHRED"
    await allFailedStore.executeConfirmedShred()
    #expect(allFailedStore.outcomeBannerSeverity == .error)
    #expect(allFailedStore.errorMessage?.contains("EIO write error") == true)

    let throwStore = ShredderStore(engine: engine, initialTargets: [targetB], mutationBus: bus)
    engine.configure {
      $0.executeShredOverride = .failure(OhMyMacEngineError.operationFailed("fatal io"))
    }
    throwStore.requestShredConfirmation()
    throwStore.apfsDisclaimerAcknowledged = true
    throwStore.confirmationInput = "SHRED"
    await throwStore.executeConfirmedShred()
    #expect(throwStore.outcomeBannerSeverity == .error)
    #expect(throwStore.errorMessage == "fatal io")

    let rustCancelStore = ShredderStore(
      engine: engine, initialTargets: [targetB], mutationBus: bus
    )
    engine.configure {
      $0.executeShredOverride = .failure(
        OhMyMacEngineError.operationFailed("Shredder operation cancelled by user")
      )
    }
    rustCancelStore.requestShredConfirmation()
    rustCancelStore.apfsDisclaimerAcknowledged = true
    rustCancelStore.confirmationInput = "SHRED"
    await rustCancelStore.executeConfirmedShred()
    #expect(rustCancelStore.outcomeBannerSeverity == .warning)
    #expect(rustCancelStore.noticeMessage == L10n.tr("shredder.outcome.cancelled"))

    let ejectStore = ShredderStore(
      engine: engine, initialTargets: [targetA, targetB], mutationBus: bus
    )
    bus.publish(.volumeEjected(source: .settings, mountPaths: ["/Volumes/USB"]))
    #expect(ejectStore.targets.isEmpty)
  }
}
