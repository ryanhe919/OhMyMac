// 管理文件粉碎机待粉碎目标列表、并发预检代际隔离、冻结确认快照、异步取消与逐项失败反馈的主线程状态容器。

import Foundation
import Observation
import OhMyMacCore

/// 标识文件粉碎机顶部反馈横幅的语义严重级别。
public enum ShredderBannerSeverity: Equatable, Sendable {
  case success
  case warning
  case error
}

/// 统筹敏感文件拖入去重、代际隔离预检、冻结双因子确认快照与底层粉碎执行的可观测状态容器。
@MainActor
@Observable
public final class ShredderStore {
  public let engine: any OhMyMacEngineProtocol
  internal let mutationBus: WorkspaceMutationBus
  internal let quickLookHandler: @MainActor (String) -> Bool
  internal let revealInFinderHandler: @MainActor (String) -> Void
  internal let filePickerHandler: @MainActor (String, String?) -> [String]

  private var activeOperationID: String?
  private var shredTask: Task<ShredExecutionReport, Error>?
  private var shredGeneration: UInt64 = 0
  private var inspectGeneration: UInt64 = 0
  private var activeInspectionCount = 0
  private var cancelRequested = false

  public var targets: [ShredTargetInspection]
  public var overwriteMode: ShredOverwriteMode
  public private(set) var confirmedTargetsSnapshot: [ShredTargetInspection] = []
  public private(set) var confirmedOverwriteMode: ShredOverwriteMode = .singlePassRandom
  public var isInspecting = false
  public var isShredding = false
  public var shredProgress: ScanProgressEvent?
  public var isConfirmSheetPresented = false
  public var apfsDisclaimerAcknowledged = false
  public var confirmationInput = ""
  public var lastOutcome: ShredExecutionReport?
  public var lastItemErrorsByPath: [String: String] = [:]
  public var outcomeBannerSeverity: ShredderBannerSeverity = .success
  public var noticeMessage: String?
  public var errorMessage: String?
  public var apfsCowNotice: String

  /// 初始化文件粉碎机状态容器并允许测试注入本地宿主服务回调。
  public init(
    engine: any OhMyMacEngineProtocol,
    initialTargets: [ShredTargetInspection] = [],
    initialOverwriteMode: ShredOverwriteMode = .singlePassRandom,
    apfsCowNotice: String? = nil,
    mutationBus: WorkspaceMutationBus = .shared,
    quickLookHandler: (@MainActor (String) -> Bool)? = nil,
    revealInFinderHandler: (@MainActor (String) -> Void)? = nil,
    filePickerHandler: (@MainActor (String, String?) -> [String])? = nil
  ) {
    self.engine = engine
    self.mutationBus = mutationBus
    self.targets = initialTargets
    self.overwriteMode = initialOverwriteMode
    self.confirmedOverwriteMode = initialOverwriteMode
    self.apfsCowNotice = apfsCowNotice ?? L10n.tr("shredder.cow.body")
    self.quickLookHandler =
      quickLookHandler ?? { path in MacOSHostServices.previewInQuickLook(path: path) }
    self.revealInFinderHandler =
      revealInFinderHandler ?? { path in MacOSHostServices.revealInFinder(path: path) }
    self.filePickerHandler =
      filePickerHandler
      ?? { title, initial in
        MacOSHostServices.chooseFilesAndFoldersPanel(title: title, initialDirectory: initial)
      }
    subscribeToWorkspaceMutations()
  }

  /// 返回当前是否存在进行中的安全预检或不可逆粉碎任务。
  public var hasActiveOperations: Bool {
    isInspecting || isShredding
  }

  /// 返回当前列表与覆写模式是否处于高危确认或粉碎执行导致的变更锁状态。
  public var isMutationLocked: Bool {
    isShredding || isConfirmSheetPresented
  }

  /// 返回已通过安全护栏准入、允许进入粉碎执行的目标列表。
  public var allowedTargets: [ShredTargetInspection] {
    targets.filter(\.isAllowed)
  }

  /// 返回被安全护栏或系统不可变标志拦截的目标列表。
  public var blockedTargets: [ShredTargetInspection] {
    targets.filter { !$0.isAllowed }
  }

  /// 返回所有允许执行粉碎目标的预计覆写总字节数。
  public var totalAllowedBytes: UInt64 {
    allowedTargets.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
  }

  /// 返回高危确认弹窗实际展示并即将执行的冻结允许目标列表。
  public var activeConfirmTargets: [ShredTargetInspection] {
    isConfirmSheetPresented && !confirmedTargetsSnapshot.isEmpty
      ? confirmedTargetsSnapshot
      : allowedTargets
  }

  /// 返回高危确认弹窗实际展示并即将执行的冻结覆写模式。
  public var activeConfirmOverwriteMode: ShredOverwriteMode {
    isConfirmSheetPresented ? confirmedOverwriteMode : overwriteMode
  }

  /// 返回冻结确认快照中所有待粉碎目标的预计总字节数。
  public var confirmedTotalBytes: UInt64 {
    activeConfirmTargets.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
  }

  /// 返回冻结确认快照中带有 Finder 锁定 (`uchg`) 标志并将自动解锁的条目数量。
  public var confirmedLockedCount: Int {
    activeConfirmTargets.filter(\.isUserImmutable).count
  }

  /// 返回冻结确认快照中检测到被其他进程占用的条目数量。
  public var confirmedInUseCount: Int {
    activeConfirmTargets.filter(\.hasOccupyingProcesses).count
  }

  /// 校验用户输入的二次确认短语是否严格匹配 `SHRED`（忽略大小写）或 `粉碎`。
  public var isConfirmationPhraseValid: Bool {
    let trimmed = confirmationInput.trimmingCharacters(in: .whitespacesAndNewlines)
    return trimmed.caseInsensitiveCompare("SHRED") == .orderedSame || trimmed == "粉碎"
  }

  /// 判断当前是否同时满足存在允许目标、非忙态、勾选 APFS 限制声明及输入确认短语四大门控条件。
  public var canConfirmShred: Bool {
    !activeConfirmTargets.isEmpty
      && !isShredding
      && !isInspecting
      && apfsDisclaimerAcknowledged
      && isConfirmationPhraseValid
  }

  /// 返回当前粉碎进度条所需的归一化进度比例（0.0 至 1.0）。
  public var shredProgressFraction: Double {
    guard let progress = shredProgress, progress.totalSteps > 0 else {
      return 0.12
    }
    return min(max(Double(progress.completedSteps) / Double(progress.totalSteps), 0.05), 1.0)
  }

  /// 在非粉碎执行且未弹出确认框时切换随机字节覆写轮数模式。
  public func setOverwriteMode(_ mode: ShredOverwriteMode) {
    guard !isMutationLocked else { return }
    overwriteMode = mode
  }

  /// 将拖放或选中的文件 URL 列表规范去重后交由底层安全护栏预检并加入目标列表。
  public func addFileURLs(_ urls: [URL]) async {
    let paths = urls.filter(\.isFileURL).map(\.path)
    await addPaths(paths)
  }

  /// 弹出系统多选文件与文件夹选择面板并将用户确认的路径异步加入目标列表。
  public func pickFilesAndFolders() {
    guard !isMutationLocked else { return }
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    let picked = filePickerHandler(L10n.tr("shredder.action.pickerTitle"), home)
    guard !picked.isEmpty else { return }
    Task { @MainActor [weak self] in
      await self?.addPaths(picked)
    }
  }

  /// 将原始路径列表规范去重后批量送入 Rust 引擎执行代际隔离预检并合并到待粉碎列表。
  public func addPaths(_ rawPaths: [String]) async {
    guard !isMutationLocked else { return }
    let existingSet = Set(targets.map { Self.normalizePath($0.path) })
    var seen = existingSet
    var uniqueNewPaths: [String] = []
    for raw in rawPaths {
      let cleaned = Self.normalizePath(raw)
      guard !cleaned.isEmpty, seen.insert(cleaned).inserted else { continue }
      uniqueNewPaths.append(cleaned)
    }
    guard !uniqueNewPaths.isEmpty else { return }

    let expectedGen = inspectGeneration
    beginInspection()
    defer { endInspection() }
    errorMessage = nil

    do {
      let plan = try await engine.inspectShredTargets(paths: uniqueNewPaths)
      guard inspectGeneration == expectedGen, !isMutationLocked else { return }
      if !plan.apfsCowNotice.isEmpty {
        apfsCowNotice = plan.apfsCowNotice
      }
      mergeInspectedTargets(plan.targets)
    } catch {
      guard inspectGeneration == expectedGen, !isMutationLocked else { return }
      errorMessage = error.localizedDescription
    }
  }

  /// 对当前列表中的所有路径重新执行代际隔离的底层安全护栏、锁定标志与占用进程检测。
  public func recheckAllTargets() async {
    guard !isMutationLocked, !targets.isEmpty else { return }
    inspectGeneration &+= 1
    let expectedGen = inspectGeneration
    let paths = targets.map(\.path)
    beginInspection()
    defer { endInspection() }
    errorMessage = nil
    lastItemErrorsByPath.removeAll()

    do {
      let plan = try await engine.inspectShredTargets(paths: paths)
      guard inspectGeneration == expectedGen, !isMutationLocked else { return }
      if !plan.apfsCowNotice.isEmpty {
        apfsCowNotice = plan.apfsCowNotice
      }
      targets = plan.targets
    } catch {
      guard inspectGeneration == expectedGen, !isMutationLocked else { return }
      errorMessage = error.localizedDescription
    }
  }

  /// 从待粉碎列表中移除指定路径（粉碎执行或高危确认期间锁定禁止改动）。
  public func removeTarget(path: String) {
    guard !isMutationLocked else { return }
    let norm = Self.normalizePath(path)
    targets.removeAll { Self.normalizePath($0.path) == norm }
    lastItemErrorsByPath.removeValue(forKey: norm)
  }

  /// 清空待粉碎目标列表、失败明细与旧执行提示（粉碎执行或高危确认期间锁定禁止改动）。
  public func clearTargets() {
    guard !isMutationLocked else { return }
    inspectGeneration &+= 1
    targets.removeAll()
    lastItemErrorsByPath.removeAll()
    noticeMessage = nil
    errorMessage = nil
    outcomeBannerSeverity = .success
  }

  /// 冻结当前允许目标集合与覆写模式快照并弹出高危双因子确认弹窗。
  public func requestShredConfirmation() {
    guard !allowedTargets.isEmpty, !isShredding, !isInspecting else { return }
    inspectGeneration &+= 1
    confirmedTargetsSnapshot = allowedTargets
    confirmedOverwriteMode = overwriteMode
    apfsDisclaimerAcknowledged = false
    confirmationInput = ""
    errorMessage = nil
    isConfirmSheetPresented = true
  }

  /// 关闭高危确认弹窗并清空冻结快照与所有临时二次确认输入（粉碎执行期间禁止关闭）。
  public func dismissConfirmationSheet() {
    guard !isShredding else { return }
    isConfirmSheetPresented = false
    confirmedTargetsSnapshot.removeAll()
    apfsDisclaimerAcknowledged = false
    confirmationInput = ""
  }

  /// 仅在双因子确认全部满足时严格提交冻结快照目标执行不可逆粉碎，未满足时硬拒绝执行。
  public func executeConfirmedShred() async {
    guard !isShredding else { return }
    guard canConfirmShred else {
      errorMessage = L10n.tr("shredder.error.confirmationRequired")
      outcomeBannerSeverity = .error
      return
    }
    let frozenTargets = activeConfirmTargets
    let frozenMode = activeConfirmOverwriteMode
    let executablePaths = frozenTargets.map(\.path)
    guard !executablePaths.isEmpty else { return }

    inspectGeneration &+= 1
    shredGeneration &+= 1
    let currentGen = shredGeneration
    let opID = "shredder-ui-\(currentGen)-\(UUID().uuidString.prefix(6))"
    activeOperationID = opID
    cancelRequested = false
    isShredding = true
    errorMessage = nil
    noticeMessage = nil
    lastItemErrorsByPath.removeAll()
    shredProgress = ScanProgressEvent(
      stage: "shredding",
      message: L10n.tr("shredder.status.shredding"),
      completedSteps: 0,
      totalSteps: UInt32(executablePaths.count),
      discoveredCount: 0
    )

    let coreEngine = engine
    let (stream, continuation) = AsyncStream.makeStream(of: ScanProgressEvent.self)
    let progressConsumer = Task { @MainActor [weak self] in
      for await event in stream {
        guard let self, self.shredGeneration == currentGen else { continue }
        self.shredProgress = event
      }
    }

    let executionTask = Task<ShredExecutionReport, Error> {
      try await withTaskCancellationHandler {
        try await coreEngine.executeShredTargets(
          paths: executablePaths,
          mode: frozenMode,
          confirmedIrreversible: true,
          operationID: opID
        ) { event in
          continuation.yield(event)
        }
      } onCancel: {
        _ = coreEngine.cancelOperation(operationID: opID)
      }
    }
    shredTask = executionTask

    let result: Result<ShredExecutionReport, Error>
    do {
      result = .success(try await executionTask.value)
    } catch {
      result = .failure(error)
    }

    continuation.finish()
    await progressConsumer.value

    let wasCancelled = cancelRequested
    isShredding = false
    activeOperationID = nil
    shredTask = nil
    shredProgress = nil
    isConfirmSheetPresented = false
    confirmedTargetsSnapshot.removeAll()
    apfsDisclaimerAcknowledged = false
    confirmationInput = ""
    cancelRequested = false

    await applyExecutionResult(result, wasCancelled: wasCancelled)
  }

  /// 立即请求底层引擎与当前粉碎任务取消执行。
  public func cancelShred() {
    guard isShredding else { return }
    cancelRequested = true
    shredGeneration &+= 1
    if let opID = activeOperationID {
      _ = engine.cancelOperation(operationID: opID)
    }
    shredTask?.cancel()
  }

  /// 对指定路径拉起 macOS 原生 Quick Look 快速预览面板。
  @discardableResult
  public func previewInQuickLook(path: String) -> Bool {
    quickLookHandler(path)
  }

  /// 在 macOS Finder 中定位并选中指定目标路径。
  public func revealInFinder(path: String) {
    revealInFinderHandler(path)
  }

  /// 递增活跃预检计数并同步忙碌态标志。
  private func beginInspection() {
    activeInspectionCount += 1
    isInspecting = activeInspectionCount > 0
  }

  /// 递减活跃预检计数并同步忙碌态标志。
  private func endInspection() {
    activeInspectionCount = max(0, activeInspectionCount - 1)
    isInspecting = activeInspectionCount > 0
  }

  /// 将最新预检条目按规范路径去重后追加或更新到目标列表。
  private func mergeInspectedTargets(_ inspected: [ShredTargetInspection]) {
    var existingByNorm = Dictionary(
      targets.enumerated().map { (Self.normalizePath($0.element.path), $0.offset) },
      uniquingKeysWith: { first, _ in first }
    )
    for item in inspected {
      let norm = Self.normalizePath(item.path)
      if let idx = existingByNorm[norm] {
        targets[idx] = item
      } else {
        existingByNorm[norm] = targets.count
        targets.append(item)
      }
    }
  }

  /// 将底层粉碎执行结果同步到剩余列表、逐项错误表与语义化反馈横幅，并在取消后重扫剩余项。
  private func applyExecutionResult(
    _ result: Result<ShredExecutionReport, Error>,
    wasCancelled: Bool
  ) async {
    switch result {
    case .success(let report):
      applySuccessReport(report)
    case .failure(let error):
      if wasCancelled || error is CancellationError || Self.isRustCancellationError(error) {
        outcomeBannerSeverity = .warning
        noticeMessage = L10n.tr("shredder.outcome.cancelled")
        errorMessage = nil
        await resyncTargetsAfterCancel()
      } else {
        outcomeBannerSeverity = .error
        errorMessage = error.localizedDescription
      }
    }
  }

  /// 应用成功、已不存在同步或部分失败的粉碎报告并向跨模块总线广播已移除路径。
  private func applySuccessReport(_ report: ShredExecutionReport) {
    lastOutcome = report
    let succeededRaw = report.outcomes.filter(\.succeeded).map(\.path)
    let alreadyGoneRaw = report.outcomes.filter { !$0.succeeded && Self.isAlreadyGoneOutcome($0) }
      .map(\.path)
    let allRemovedRaw = succeededRaw + alreadyGoneRaw
    let removedNormSet = WorkspacePathMatcher.normalizeSet(allRemovedRaw)
    targets.removeAll { WorkspacePathMatcher.matches($0.path, against: removedNormSet) }

    var failedMap: [String: String] = [:]
    var realFailedCount = 0
    for item in report.outcomes where !item.succeeded && !Self.isAlreadyGoneOutcome(item) {
      realFailedCount += 1
      if let err = item.error, !err.isEmpty {
        failedMap[Self.normalizePath(item.path)] = err
      }
    }
    lastItemErrorsByPath = failedMap

    if !allRemovedRaw.isEmpty {
      let coreEngine = engine
      Task.detached(priority: .utility) {
        _ = try? coreEngine.reconcileRemovedPaths(
          removedIDs: [],
          removedPaths: allRemovedRaw,
          trashEmptied: false
        )
      }
      mutationBus.publish(
        .filesRemoved(
          source: .shredder,
          itemIDs: [],
          paths: removedNormSet,
          movedToTrash: false
        )
      )
    }
    if report.shreddedCount > 0 || realFailedCount > 0 {
      mutationBus.publish(.activityRecorded(source: .shredder))
    }

    let unlockedCount = report.outcomes.filter { $0.succeeded && $0.unlockedImmutable }.count
    let alreadySuffix =
      alreadyGoneRaw.isEmpty
      ? "" : L10n.tr("sync.alreadyGone.suffix", Int64(alreadyGoneRaw.count))
    if report.shreddedCount > 0 {
      var message = L10n.tr(
        "shredder.outcome.completed",
        Int64(report.shreddedCount),
        SpaceLensFormatting.formatBytes(report.totalShreddedBytes)
      )
      if unlockedCount > 0 {
        message += L10n.tr("shredder.outcome.unlockedSuffix", Int64(unlockedCount))
      }
      if realFailedCount > 0 {
        message += L10n.tr("shredder.outcome.partialSuffix", Int64(realFailedCount))
        outcomeBannerSeverity = .warning
      } else {
        outcomeBannerSeverity = .success
      }
      noticeMessage = message + alreadySuffix
    } else if !alreadyGoneRaw.isEmpty && realFailedCount == 0 {
      outcomeBannerSeverity = .success
      noticeMessage = L10n.tr("sync.alreadyGone.only", Int64(alreadyGoneRaw.count))
    } else {
      let firstErr =
        report.outcomes.first(where: { $0.error != nil && !Self.isAlreadyGoneOutcome($0) })?.error
        ?? report.warnings.first
        ?? L10n.tr("shredder.error.confirmationRequired")
      outcomeBannerSeverity = .error
      errorMessage = L10n.tr("shredder.outcome.failed", firstErr)
    }
  }

  /// 订阅全局跨模块状态变更总线，自动移除已被其他模块删除或驱逐的粉碎候选目标。
  private func subscribeToWorkspaceMutations() {
    mutationBus.subscribe(owner: self) { [weak self] event in
      guard let self, !self.isShredding else { return }
      switch event {
      case .filesRemoved(let source, _, let paths, _):
        guard source != .shredder, !paths.isEmpty else { return }
        let norm = WorkspacePathMatcher.normalizeSet(paths)
        self.targets.removeAll { WorkspacePathMatcher.matches($0.path, against: norm) }
        self.lastItemErrorsByPath = self.lastItemErrorsByPath.filter {
          !WorkspacePathMatcher.matches($0.key, against: norm)
        }
      default:
        break
      }
    }
  }

  /// 判断单条粉碎失败回执是否仅由目标文件在执行前已被移除导致。
  private static func isAlreadyGoneOutcome(_ item: ShredItemOutcome) -> Bool {
    guard let err = item.error else { return false }
    return err.localizedCaseInsensitiveContains("no such file or directory")
      || err.contains("已不存在")
      || err.contains("已被移除")
  }

  /// 在粉碎被中途取消后重新预检列表以剔除已被前期步骤销毁的条目并刷新剩余项状态。
  private func resyncTargetsAfterCancel() async {
    guard !targets.isEmpty else { return }
    let paths = targets.map(\.path)
    beginInspection()
    defer { endInspection() }
    if let plan = try? await engine.inspectShredTargets(paths: paths) {
      targets = plan.targets.filter { target in
        if let reason = target.blockReason, reason.contains("No such file or directory") {
          return false
        }
        return true
      }
    }
  }

  /// 判断底层 Rust 返回的错误文案是否代表粉碎操作主动取消。
  private static func isRustCancellationError(_ error: Error) -> Bool {
    let lower = error.localizedDescription.lowercased()
    return lower.contains("shredder operation cancelled")
      || lower.contains("shredder inspection cancelled")
  }

  /// 清理路径首尾空白并折叠尾部多余斜杠而不解引用符号链接。
  internal static func normalizePath(_ raw: String) -> String {
    var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    while trimmed.count > 1 && trimmed.hasSuffix("/") {
      trimmed.removeLast()
    }
    return trimmed
  }
}
