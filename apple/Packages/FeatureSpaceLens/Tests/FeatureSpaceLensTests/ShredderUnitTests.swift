// 验证文件粉碎机拖放去重、受保护项排除、双因子高危确认门控、未确认硬拒绝与执行态变更锁。

import FeatureSpaceLens
import Foundation
import OhMyMacCore
import Testing

/// 文件粉碎机主线程状态容器核心单元测试套件。
@MainActor
@Suite("Unit: FeatureSpaceLens Shredder Store")
struct ShredderUnitTests {
  /// 验证拖入 URL 规范去重、非文件 URL 忽略以及受保护目标自动归入拦截列表。
  @Test("Drop ingestion deduplicates paths, ignores non-file URLs, and classifies blocked targets")
  func dropDeduplicationAndBlockedClassification() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = ShredderStore(engine: engine, mutationBus: WorkspaceMutationBus())

    let urls: [URL] = [
      URL(fileURLWithPath: "/Users/demo/Desktop/secret.pdf"),
      URL(fileURLWithPath: "/Users/demo/Desktop/secret.pdf/"),
      URL(fileURLWithPath: "/System/Library"),
      URL(fileURLWithPath: "/Users/demo/.ssh/id_ed25519"),
      URL(string: "https://example.com/ignored")
        ?? URL(fileURLWithPath: "/Users/demo/Desktop/secret.pdf"),
    ]
    await store.addFileURLs(urls)

    #expect(store.targets.count == 3)
    #expect(store.allowedTargets.count == 1)
    #expect(store.blockedTargets.count == 2)
    #expect(store.allowedTargets.first?.path == "/Users/demo/Desktop/secret.pdf")
    #expect(store.apfsCowNotice.contains("APFS"))
  }

  /// 验证未勾选 APFS 声明或未键入合法确认短语时双因子门控锁死且硬拒绝调用底层粉碎引擎。
  @Test("Double confirmation gate requires both APFS checkbox and exact SHRED/粉碎 phrase")
  func doubleConfirmationGateAndHardRefusal() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = ShredderStore(
      engine: engine,
      initialTargets: MockOhMyMacEngine.sampleShredTargets, mutationBus: WorkspaceMutationBus()
    )

    store.requestShredConfirmation()
    #expect(store.isConfirmSheetPresented)
    #expect(!store.apfsDisclaimerAcknowledged)
    #expect(store.confirmationInput.isEmpty)
    #expect(!store.canConfirmShred)

    await store.executeConfirmedShred()
    #expect(store.errorMessage != nil)
    #expect(engine.shredderMock.executionSnapshot().count == 0)

    store.apfsDisclaimerAcknowledged = true
    store.confirmationInput = "DELETE"
    #expect(!store.isConfirmationPhraseValid)
    #expect(!store.canConfirmShred)
    await store.executeConfirmedShred()
    #expect(engine.shredderMock.executionSnapshot().count == 0)

    store.apfsDisclaimerAcknowledged = false
    store.confirmationInput = "SHRED"
    #expect(store.isConfirmationPhraseValid)
    #expect(!store.canConfirmShred)

    store.apfsDisclaimerAcknowledged = true
    store.confirmationInput = "  shred  "
    #expect(store.canConfirmShred)

    store.confirmationInput = "粉碎"
    #expect(store.canConfirmShred)
  }

  /// 验证正式确认执行时仅提交允许目标、自动排除受保护项、清理成功项并重置高危确认状态。
  @Test("Confirmed execution excludes blocked targets, clears shredded items, and resets gates")
  func confirmedExecutionExcludesBlockedAndResetsState() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let store = ShredderStore(
      engine: engine,
      initialTargets: MockOhMyMacEngine.sampleShredTargets,
      initialOverwriteMode: .threePassRandom, mutationBus: WorkspaceMutationBus()
    )

    store.requestShredConfirmation()
    store.apfsDisclaimerAcknowledged = true
    store.confirmationInput = "粉碎"
    #expect(store.canConfirmShred)

    await store.executeConfirmedShred()

    let snap = engine.shredderMock.executionSnapshot()
    #expect(snap.count == 1)
    #expect(snap.confirmed == true)
    #expect(snap.mode == .threePassRandom)
    #expect(snap.paths.count == 3)
    #expect(!snap.paths.contains("/Users/demo/.ssh/id_ed25519"))

    #expect(store.allowedTargets.isEmpty)
    #expect(store.blockedTargets.count == 1)
    #expect(store.lastOutcome?.shreddedCount == 3)
    #expect(store.lastOutcome?.failedCount == 0)
    #expect(store.noticeMessage != nil)
    #expect(!store.isConfirmSheetPresented)
    #expect(!store.apfsDisclaimerAcknowledged)
    #expect(store.confirmationInput.isEmpty)
  }

  /// 验证粉碎执行期间 (`isShredding == true`) 锁定列表编辑、覆写模式切换、弹窗关闭及工作区切换。
  @Test("Active shredding state locks list mutations, pass mode changes, and workspace switching")
  func activeShreddingLocksAllMutationsAndWorkspaceSwitch() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let shredder = ShredderStore(
      engine: engine,
      initialTargets: MockOhMyMacEngine.sampleShredTargets, mutationBus: WorkspaceMutationBus()
    )
    let spaceLens = SpaceLensStore(
      engine: engine,
      initialWorkspaceMode: .shredder,
      shredderStore: shredder, mutationBus: WorkspaceMutationBus()
    )

    shredder.isShredding = true
    shredder.isConfirmSheetPresented = true
    #expect(spaceLens.hasActiveOperations)

    await shredder.addPaths(["/Users/demo/Desktop/new.txt"])
    shredder.removeTarget(path: "/Users/demo/Desktop/legacy-api-keys.env")
    shredder.clearTargets()
    shredder.setOverwriteMode(.threePassRandom)
    shredder.dismissConfirmationSheet()
    spaceLens.setWorkspaceMode(.spaceLens)

    #expect(shredder.targets.count == MockOhMyMacEngine.sampleShredTargets.count)
    #expect(shredder.overwriteMode == .singlePassRandom)
    #expect(shredder.isConfirmSheetPresented)
    #expect(spaceLens.workspaceMode == .shredder)

    shredder.isShredding = false
    spaceLens.setWorkspaceMode(.spaceLens)
    #expect(spaceLens.workspaceMode == .spaceLens)
  }

  /// 验证文件选择面板回调、Quick Look 与 Finder 定位委托能正确触发。
  @Test("Host service hooks forward picker, Quick Look, and Reveal in Finder actions")
  func hostServiceHooksWork() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    var quickLooked: String?
    var revealed: String?
    let store = ShredderStore(
      engine: engine,
      mutationBus: WorkspaceMutationBus(),
      quickLookHandler: { path in
        quickLooked = path
        return true
      },
      revealInFinderHandler: { path in
        revealed = path
      },
      filePickerHandler: { _, _ in
        ["/Users/demo/Documents/picked.dat"]
      }
    )

    store.pickFilesAndFolders()
    let loaded = await waitUntil { store.targets.count == 1 && !store.isInspecting }
    #expect(loaded)
    #expect(store.targets.count == 1)
    #expect(store.previewInQuickLook(path: "/Users/demo/Documents/picked.dat"))
    #expect(quickLooked == "/Users/demo/Documents/picked.dat")
    store.revealInFinder(path: "/Users/demo/Documents/picked.dat")
    #expect(revealed == "/Users/demo/Documents/picked.dat")
  }

  /// 验证确认弹窗打开期间冻结目标快照与覆写模式，拒绝并发新增、移除或切换模式注入。
  @Test(
    "Frozen confirmation snapshot locks mutations while sheet is open and executes exact snapshot")
  func frozenConfirmationSnapshotBlocksConcurrentMutations() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let initial = Array(MockOhMyMacEngine.sampleShredTargets.prefix(2))
    let store = ShredderStore(
      engine: engine,
      initialTargets: initial,
      initialOverwriteMode: .singlePassRandom, mutationBus: WorkspaceMutationBus()
    )

    store.requestShredConfirmation()
    #expect(store.isConfirmSheetPresented)
    #expect(store.confirmedTargetsSnapshot.count == 2)
    #expect(store.confirmedOverwriteMode == .singlePassRandom)

    await store.addPaths(["/Users/demo/Desktop/sneaky-drop.txt"])
    store.setOverwriteMode(.threePassRandom)
    store.removeTarget(path: initial[0].path)
    store.clearTargets()

    #expect(store.targets.count == 2)
    #expect(store.overwriteMode == .singlePassRandom)
    #expect(store.activeConfirmTargets.count == 2)

    store.apfsDisclaimerAcknowledged = true
    store.confirmationInput = "SHRED"
    await store.executeConfirmedShred()

    let snap = engine.shredderMock.executionSnapshot()
    #expect(snap.count == 1)
    #expect(snap.mode == .singlePassRandom)
    #expect(snap.paths == initial.map(\.path))
    #expect(store.confirmedTargetsSnapshot.isEmpty)
  }

  /// 验证部分粉碎失败时显示警告级别横幅、保留失败条目并直接透出单行失败原因。
  @Test("Partial shred failure surfaces amber warning severity and per-item failure reasons")
  func partialShredFailureSurfacesWarningAndPerItemErrors() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let failingPath = "/Users/demo/Desktop/legacy-api-keys.env"
    engine.shredderMock.setForcedFailure(path: failingPath, reason: "EPERM: busy descriptor")

    let store = ShredderStore(
      engine: engine,
      initialTargets: MockOhMyMacEngine.sampleShredTargets, mutationBus: WorkspaceMutationBus()
    )
    store.requestShredConfirmation()
    store.apfsDisclaimerAcknowledged = true
    store.confirmationInput = "SHRED"

    await store.executeConfirmedShred()

    #expect(store.lastOutcome?.shreddedCount == 2)
    #expect(store.lastOutcome?.failedCount == 1)
    #expect(store.outcomeBannerSeverity == .warning)
    #expect(store.noticeMessage != nil)
    #expect(store.errorMessage == nil)
    #expect(store.lastItemErrorsByPath[failingPath] == "EPERM: busy descriptor")
    #expect(store.targets.contains { $0.path == failingPath })
    #expect(store.targets.count == 2)
  }

  /// 验证运行中调用 `cancelShred()` 可安全中止粉碎并显示中止提示而非红字异常。
  @Test("Cancelling active shred stops execution cleanly with cancelled notice")
  func cancelShredStopsExecutionCleanly() async {
    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 300)
    let store = ShredderStore(
      engine: engine,
      initialTargets: Array(MockOhMyMacEngine.sampleShredTargets.prefix(1)),
      mutationBus: WorkspaceMutationBus()
    )
    store.requestShredConfirmation()
    store.apfsDisclaimerAcknowledged = true
    store.confirmationInput = "SHRED"

    let runTask = Task { @MainActor in
      await store.executeConfirmedShred()
    }
    let started = await waitUntil(pollInterval: .milliseconds(5)) { store.isShredding }
    #expect(started)
    #expect(store.isShredding)
    store.cancelShred()
    await runTask.value

    #expect(!store.isShredding)
    #expect(store.errorMessage == nil)
    #expect(store.outcomeBannerSeverity == .warning)
    #expect(store.noticeMessage == L10n.tr("shredder.outcome.cancelled"))
  }

  /// 验证零字节大小格式化返回稳定的 `0 B` 而非英文 `Zero KB`。
  @Test("Zero byte formatting renders 0 B consistently")
  func zeroByteFormattingReturnsZeroBytes() {
    #expect(SpaceLensFormatting.formatBytes(0) == "0 B")
  }

  /// 使用单调时钟轮询等待条件满足，避免在并发代码覆盖率负载下依赖固定休眠时长。
  private func waitUntil(
    timeout: Duration = .seconds(5),
    pollInterval: Duration = .milliseconds(10),
    condition: @MainActor () -> Bool
  ) async -> Bool {
    let clock = ContinuousClock()
    let deadline = clock.now.advanced(by: timeout)
    while !condition() {
      if clock.now >= deadline {
        return false
      }
      try? await Task.sleep(for: pollInterval)
    }
    return true
  }
}
