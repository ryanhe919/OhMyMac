// 为模拟引擎提供文件粉碎机的确定性样本目标、安全护栏判定与不可逆执行模拟实现。

import Foundation

extension MockOhMyMacEngine {
  public static let sampleShredderCowNotice =  // 模拟粉碎预检返回的 APFS 写时复制物理限制声明
    "APFS SSD Copy-on-Write (CoW) Notice: On macOS APFS SSDs, flash wear-leveling, Copy-on-Write blocks, and local Time Machine snapshots may retain copies of overwritten data. Enable FileVault full-disk encryption for maximum confidentiality."

  public static let sampleShredTargets: [ShredTargetInspection] = [  // 文件粉碎机确定性多态样本目标列表
    ShredTargetInspection(
      path: "/Users/demo/Documents/2025-Tax-Return-Final.pdf",
      canonicalPath: "/Users/demo/Documents/2025-Tax-Return-Final.pdf",
      name: "2025-Tax-Return-Final.pdf",
      kind: .file,
      sizeBytes: 18_420_000,
      itemCount: 1,
      isUserImmutable: true,
      isSystemImmutable: false,
      occupyingProcesses: [],
      safety: .allowed
    ),
    ShredTargetInspection(
      path: "/Users/demo/Downloads/Confidential-Export",
      canonicalPath: "/Users/demo/Downloads/Confidential-Export",
      name: "Confidential-Export",
      kind: .directory,
      sizeBytes: 142_600_000,
      itemCount: 38,
      isUserImmutable: false,
      isSystemImmutable: false,
      occupyingProcesses: ["Preview (pid 4812)"],
      safety: .allowed
    ),
    ShredTargetInspection(
      path: "/Users/demo/Desktop/legacy-api-keys.env",
      canonicalPath: "/Users/demo/Desktop/legacy-api-keys.env",
      name: "legacy-api-keys.env",
      kind: .file,
      sizeBytes: 12_480,
      itemCount: 1,
      isUserImmutable: false,
      isSystemImmutable: false,
      occupyingProcesses: [],
      safety: .allowed
    ),
    ShredTargetInspection(
      path: "/Users/demo/.ssh/id_ed25519",
      canonicalPath: nil,
      name: "id_ed25519",
      kind: .file,
      sizeBytes: 0,
      itemCount: 0,
      isUserImmutable: false,
      isSystemImmutable: false,
      occupyingProcesses: [],
      safety: .blocked(reason: "protected credential or AI user-data directory (.ssh/)")
    ),
  ]

  /// 构造包含可执行目标与受保护拦截项的确定性粉碎预检计划样本。
  public static func sampleShredPlanReport() -> ShredPlanReport {
    let allowed = sampleShredTargets.filter(\.isAllowed)
    let blocked = sampleShredTargets.filter { !$0.isAllowed }
    let bytes = allowed.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    return ShredPlanReport(
      targets: sampleShredTargets,
      allowedCount: UInt32(allowed.count),
      blockedCount: UInt32(blocked.count),
      totalAllowedBytes: bytes,
      apfsCowNotice: sampleShredderCowNotice
    )
  }

  /// 模拟异步预检待粉碎目标列表，支持自定义夹具覆盖与系统保护路径自动拦截。
  public func inspectShredTargets(paths: [String]) async throws -> ShredPlanReport {
    if smartCareSimulatedDelayMs > 0 {
      try await Task.sleep(for: .milliseconds(min(smartCareSimulatedDelayMs, 40)))
    }
    if let err = smartCareScanError {
      throw OhMyMacEngineError.operationFailed(err)
    }

    let custom = shredderMock.lock.withLock { shredderMock.customInspectionsByPath }
    let built: [ShredTargetInspection] = paths.map { rawPath in
      if let registered = custom[rawPath] {
        return registered
      }
      if let preset = Self.sampleShredTargets.first(where: { $0.path == rawPath }) {
        return preset
      }
      return buildDefaultMockInspection(for: rawPath)
    }

    let allowed = built.filter(\.isAllowed)
    let blocked = built.filter { !$0.isAllowed }
    let totalBytes = allowed.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }
    return ShredPlanReport(
      targets: built,
      allowedCount: UInt32(allowed.count),
      blockedCount: UInt32(blocked.count),
      totalAllowedBytes: totalBytes,
      apfsCowNotice: Self.sampleShredderCowNotice
    )
  }

  /// 模拟异步执行不可逆文件粉碎，强制校验确认标志并写入活动历史记录。
  public func executeShredTargets(
    paths: [String],
    mode: ShredOverwriteMode,
    confirmedIrreversible: Bool,
    operationID: String?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> ShredExecutionReport {
    guard confirmedIrreversible else {
      throw OhMyMacEngineError.invalidArgument(L10n.tr("shredder.error.confirmationRequired"))
    }
    guard !paths.isEmpty else {
      throw OhMyMacEngineError.invalidArgument("at least one target path is required")
    }
    if smartCareSimulatedDelayMs > 0 {
      try await Task.sleep(for: .milliseconds(min(smartCareSimulatedDelayMs, 500)))
    }
    if let opID = operationID,
      stateLock.withLock({ mockCancelledOperationIDs.contains(opID) })
    {
      throw CancellationError()
    }
    if let err = smartCareScanError {
      throw OhMyMacEngineError.operationFailed(err)
    }

    shredderMock.lock.withLock {
      shredderMock.executeCallCount += 1
      shredderMock.lastExecutedPaths = paths
      shredderMock.lastExecutedMode = mode
      shredderMock.lastConfirmedIrreversible = confirmedIrreversible
    }

    let plan = try await inspectShredTargets(paths: paths)
    let report = buildMockShredExecutionReport(plan: plan, mode: mode, onProgress: onProgress)
    if report.shreddedCount > 0 {
      let status: ActivityStatus = report.failedCount > 0 ? .partial : .succeeded
      _ = try? recordActivity(
        NewActivityEvent(
          module: .spaceLens,
          action: "shred_files",
          title: "文件粉碎（\(report.shreddedCount) 项）",
          detail: "\(mode.passCount) 轮随机覆写",
          reclaimedBytes: report.totalShreddedBytes,
          itemCount: report.shreddedCount &+ report.failedCount,
          status: status
        )
      )
    }
    return report
  }

  /// 按预检计划与失败注入配置组装模拟粉碎执行结果报告并推送进度事件。
  private func buildMockShredExecutionReport(
    plan: ShredPlanReport,
    mode: ShredOverwriteMode,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) -> ShredExecutionReport {
    let forcedFailures = shredderMock.lock.withLock { shredderMock.forcedFailurePaths }
    let totalSteps = UInt32(max(plan.targets.count, 1))
    var outcomes: [ShredItemOutcome] = []
    var warnings: [String] = []
    var shreddedCount: UInt32 = 0
    var failedCount: UInt32 = 0
    var totalShreddedBytes: UInt64 = 0

    for (idx, target) in plan.targets.enumerated() {
      onProgress?(
        ScanProgressEvent(
          stage: "shredding",
          message: target.name,
          completedSteps: UInt32(idx),
          totalSteps: totalSteps,
          discoveredCount: shreddedCount
        )
      )
      if let forced = forcedFailures[target.path] {
        failedCount &+= 1
        warnings.append("\(target.path): \(forced)")
        outcomes.append(ShredItemOutcome(path: target.path, succeeded: false, error: forced))
      } else if let reason = target.blockReason {
        failedCount &+= 1
        warnings.append("\(target.path): \(reason)")
        outcomes.append(ShredItemOutcome(path: target.path, succeeded: false, error: reason))
      } else {
        shreddedCount &+= 1
        totalShreddedBytes = totalShreddedBytes &+ target.sizeBytes
        outcomes.append(
          ShredItemOutcome(
            path: target.path,
            succeeded: true,
            bytesShredded: target.sizeBytes,
            unlockedImmutable: target.isUserImmutable,
            error: nil
          )
        )
      }
    }

    onProgress?(
      ScanProgressEvent(
        stage: "completed",
        message: "completed",
        completedSteps: totalSteps,
        totalSteps: totalSteps,
        discoveredCount: shreddedCount
      )
    )

    return ShredExecutionReport(
      dryRun: false,
      mode: mode,
      outcomes: outcomes,
      shreddedCount: shreddedCount,
      failedCount: failedCount,
      totalShreddedBytes: totalShreddedBytes,
      durationMs: 36,
      warnings: warnings
    )
  }

  /// 为未显式注册夹具的路径按保护规则生成模拟预检记录。
  private func buildDefaultMockInspection(for rawPath: String) -> ShredTargetInspection {
    let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
    let leaf = URL(fileURLWithPath: trimmed).lastPathComponent
    let displayName = leaf.isEmpty ? trimmed : leaf
    if let reason = mockShredBlockReason(for: trimmed) {
      return ShredTargetInspection(
        path: rawPath,
        canonicalPath: nil,
        name: displayName,
        kind: .file,
        sizeBytes: 0,
        itemCount: 0,
        safety: .blocked(reason: reason)
      )
    }
    return ShredTargetInspection(
      path: rawPath,
      canonicalPath: trimmed,
      name: displayName,
      kind: .file,
      sizeBytes: 4_096_000,
      itemCount: 1,
      safety: .allowed
    )
  }

  /// 判断模拟路径是否命中系统根目录、穿越或敏感用户凭据保护规则。
  private func mockShredBlockReason(for path: String) -> String? {
    let lower = path.lowercased()
    if lower.isEmpty || !lower.hasPrefix("/") || lower.contains("..") {
      return "invalid or traversal path is not allowed"
    }
    let blockedPrefixes = [
      "/system", "/library", "/applications", "/usr", "/bin", "/sbin", "/etc", "/var",
      "/private/etc", "/volumes/.timemachine",
    ]
    for prefix in blockedPrefixes where lower == prefix || lower.hasPrefix(prefix + "/") {
      return "protected macOS system path (\(prefix))"
    }
    let sensitiveSegments = ["/.ssh", "/.gnupg", "/.claude", "/.codex", "/.gemini"]
    for segment in sensitiveSegments where lower.contains(segment) {
      return "protected credential or AI user-data directory (\(segment))"
    }
    return nil
  }
}
