// 为模拟引擎提供性能维护八项例程目录、挂载卷样本、Mail 运行阻断及流式执行实现。

import Foundation

extension MockOhMyMacEngine {
  public static let sampleMaintenanceTasks: [MaintenanceTaskDescriptor] = [  // 预置的八项系统维护任务目录样本
    MaintenanceTaskDescriptor(
      id: .freeUpRam,
      title: "释放活跃与文件缓存内存",
      summary: "采集前后内存指标并尝试通过 purge 释放非活跃磁盘缓存，返回前后可用内存对比。",
      risk: .requiresAdmin,
      requiresAdmin: true,
      supportsVolumeSelection: false,
      recommendedSelected: false,
      privilegeNote: "在 macOS 上 /usr/sbin/purge 需要管理员权限，未提权时返回前后内存采样与终端提权指令。"
    ),
    MaintenanceTaskDescriptor(
      id: .flushDnsCache,
      title: "刷新 DNS 缓存",
      summary: "清理系统目录服务缓存并向 mDNSResponder 发送重载信号，排查域名解析异常与网络卡顿。",
      risk: .requiresAdmin,
      requiresAdmin: true,
      supportsVolumeSelection: false,
      recommendedSelected: false,
      privilegeNote: "dscacheutil 可在普通权限运行；向 mDNSResponder 发送 HUP 信号需要管理员权限。"
    ),
    MaintenanceTaskDescriptor(
      id: .reindexSpotlight,
      title: "重建 Spotlight 搜索索引",
      summary: "查询选定 APFS/HFS 用户卷的 Spotlight 索引状态并触发重建，修复搜索缺失或结果陈旧。",
      risk: .requiresAdmin,
      requiresAdmin: true,
      supportsVolumeSelection: true,
      recommendedSelected: false,
      privilegeNote: "严格排除 SIP 与系统保留卷；执行 /usr/bin/mdutil -E 需要管理员权限。"
    ),
    MaintenanceTaskDescriptor(
      id: .freeUpPurgeableSpace,
      title: "释放 APFS 可清除空间",
      summary: "评估启动盘 APFS 可用与可清除容量，并安全瘦身本地 Time Machine 快照（绝不写入大临时文件）。",
      risk: .destructiveReview,
      requiresAdmin: false,
      supportsVolumeSelection: false,
      recommendedSelected: false,
      privilegeNote: "将清理旧的本地 APFS 快照（不影响外置备份盘），需显式勾选确认。"
    ),
    MaintenanceTaskDescriptor(
      id: .speedUpMail,
      title: "加速 Apple Mail 邮箱索引",
      summary: "确认 Apple Mail 已退出后创建 0700 私有同卷备份，对 Envelope Index 执行 SQLite VACUUM 压缩与完整性校验。",
      risk: .safe,
      requiresAdmin: false,
      supportsVolumeSelection: false,
      recommendedSelected: true,
      privilegeNote: "访问 ~/Library/Mail 需要完全磁盘访问权限 (FDA)；若 Apple Mail 正在运行将自动安全拦截。"
    ),
    MaintenanceTaskDescriptor(
      id: .verifyStartupDisk,
      title: "只读校验启动磁盘",
      summary: "严格以只读模式执行 diskutil verifyVolume / 检查启动卷文件系统健康，绝不写入系统卷。",
      risk: .safe,
      requiresAdmin: false,
      supportsVolumeSelection: false,
      recommendedSelected: true
    ),
    MaintenanceTaskDescriptor(
      id: .repairHomePermissionsAndLaunchServices,
      title: "修复主目录权限与 Launch Services",
      summary: "重建当前用户域 Launch Services 打开方式注册表，并安全审计修复用户主目录顶层权限。",
      risk: .safe,
      requiresAdmin: false,
      supportsVolumeSelection: false,
      recommendedSelected: true,
      privilegeNote: "仅作用于当前用户域与 $HOME 顶层常规目录，绝不修改 /System、SIP 或敏感凭据目录。"
    ),
    MaintenanceTaskDescriptor(
      id: .periodicMaintenance,
      title: "现代系统定期维护",
      summary: "适配 macOS 15/26：重置当前用户字体缓存、统计用户诊断日志轮转状态并刷新安全缓存摘要。",
      risk: .safe,
      requiresAdmin: false,
      supportsVolumeSelection: false,
      recommendedSelected: true
    ),
  ]

  public static let sampleMaintenanceVolumes: [MaintenanceVolumeOption] = [  // 可选挂载卷样本
    MaintenanceVolumeOption(
      path: "/",
      name: "Macintosh HD",
      indexingStatus: "已启用索引",
      isStartupDisk: true
    ),
    MaintenanceVolumeOption(
      path: "/Volumes/StudioSSD",
      name: "StudioSSD",
      indexingStatus: "已启用索引",
      isStartupDisk: false
    ),
  ]

  public static let sampleMaintenanceOverview = MaintenanceOverview(  // 预置的系统性能维护总览样本
    tasks: sampleMaintenanceTasks,
    volumes: sampleMaintenanceVolumes,
    ramTotalBytes: 34_359_738_368,
    ramAvailableBytes: 12_884_901_888,
    lastRunEpochSecs: 1_766_463_600,
    recommendedTaskCount: 4
  )

  /// 配置模拟环境中 Apple Mail 是否处于运行态以便测试强阻断护栏。
  public func setMockMailRunning(_ running: Bool) {
    stateLock.withLock {
      mockMailRunning = running
    }
  }

  /// 返回内存模拟引擎当前的系统性能维护总览数据。
  public func maintenanceOverview() async -> MaintenanceOverview {
    stateLock.withLock { mockMaintenanceOverview }
  }

  /// 模拟异步执行选定的系统性能维护任务、推送流式日志并返回前后指标对比报告。
  public func runMaintenanceTasks(
    _ request: MaintenanceRunRequest,
    onLog: (@Sendable (MaintenanceLogEvent) -> Void)?
  ) async throws -> MaintenanceRunReport {
    try await runMaintenanceTasks(request, onLog: onLog, onSudoPrompt: nil)
  }

  /// 模拟异步执行选定的系统性能维护任务，支持在提供管理员密码回调时验证完整提权与取消流程。
  public func runMaintenanceTasks(
    _ request: MaintenanceRunRequest,
    onLog: (@Sendable (MaintenanceLogEvent) -> Void)?,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async throws -> MaintenanceRunReport {
    if request.taskIDs.isEmpty {
      throw OhMyMacEngineError.invalidArgument("至少需要选择一项维护任务")
    }
    if let err = smartCareScanError {
      throw OhMyMacEngineError.operationFailed(err)
    }

    let opID = request.operationID ?? "mock-maint-\(UUID().uuidString.prefix(8))"
    let mailRunning = stateLock.withLock { mockMailRunning }
    var results: [MaintenanceTaskResult] = []
    var succeeded: UInt32 = 0
    var failed: UInt32 = 0
    var blocked: UInt32 = 0
    var reclaimed: UInt64 = 0

    for taskID in request.taskIDs {
      let isCancelled =
        Task.isCancelled || stateLock.withLock { mockCancelledOperationIDs.contains(opID) }
      if isCancelled {
        let cancelled = MaintenanceTaskResult(
          taskID: taskID,
          status: .cancelled,
          summary: "维护任务已被用户取消",
          detail: "已终止模拟子进程并中止后续例程。"
        )
        results.append(cancelled)
        continue
      }

      onLog?(
        MaintenanceLogEvent(
          operationID: opID,
          taskID: taskID,
          stream: "status",
          line: "开始执行 \(taskID.rawValue)…",
          timestampEpochSecs: 1_766_550_000
        )
      )
      if smartCareSimulatedDelayMs > 0 {
        try await Task.sleep(for: .milliseconds(smartCareSimulatedDelayMs))
      }

      let result = await Self.resolveMockMaintenanceResult(
        taskID: taskID,
        targetVolume: request.targetVolume,
        operationID: opID,
        mailRunning: mailRunning,
        onSudoPrompt: onSudoPrompt
      )
      onLog?(
        MaintenanceLogEvent(
          operationID: opID,
          taskID: taskID,
          stream: result.status == .blocked || result.status == .failed ? "stderr" : "stdout",
          line: result.summary,
          timestampEpochSecs: 1_766_550_001
        )
      )
      results.append(result)
      reclaimed &+= result.reclaimedBytes
      switch result.status {
      case .succeeded, .partial: succeeded += 1
      case .failed: failed += 1
      case .blocked: blocked += 1
      case .cancelled: break
      }
    }

    return MaintenanceRunReport(
      results: results,
      succeededCount: succeeded,
      failedCount: failed,
      blockedCount: blocked,
      totalReclaimedBytes: reclaimed,
      durationMs: UInt64(max(results.count * 45, 20)),
      completedAtEpochSecs: 1_766_550_005
    )
  }

  /// 按是否提供管理员授权回调决定模拟系统维护任务返回已提权成功结果或未提权拦截结果。
  private static func resolveMockMaintenanceResult(
    taskID: MaintenanceTaskID,
    targetVolume: String?,
    operationID: String,
    mailRunning: Bool,
    onSudoPrompt: (@Sendable (SudoPromptRequest) -> String?)?
  ) async -> MaintenanceTaskResult {
    let requiresAdmin =
      taskID == .freeUpRam || taskID == .flushDnsCache || taskID == .reindexSpotlight
    guard requiresAdmin, let onSudoPrompt else {
      return buildMockMaintenanceResult(
        taskID: taskID,
        targetVolume: targetVolume,
        mailRunning: mailRunning
      )
    }
    if taskID == .reindexSpotlight {
      let vol = targetVolume ?? "/"
      if vol.hasPrefix("/System") || vol.contains("..") {
        return buildMockSystemMaintenanceResult(taskID: taskID, targetVolume: targetVolume)
      }
    }
    let promptRequest = SudoPromptRequest(
      operationID: operationID,
      prompt: "Password:",
      attempt: 1
    )
    let password = await Task.detached(priority: .userInitiated) {
      onSudoPrompt(promptRequest)
    }.value
    guard let password, !password.isEmpty else {
      return buildMockCancelledAdminResult(taskID: taskID, targetVolume: targetVolume)
    }
    return buildMockElevatedSuccessResult(taskID: taskID, targetVolume: targetVolume)
  }

  /// 构造完成管理员授权后的模拟特权维护任务成功回执。
  private static func buildMockElevatedSuccessResult(
    taskID: MaintenanceTaskID,
    targetVolume: String?
  ) -> MaintenanceTaskResult {
    switch taskID {
    case .freeUpRam:
      return MaintenanceTaskResult(
        taskID: .freeUpRam,
        status: .succeeded,
        summary: "已完成磁盘缓存释放，可用内存增加 1.40 GB",
        detail: "已通过管理员授权执行 /usr/sbin/purge 并完成前后内存对比。",
        beforeMetric: "可用 12.88 GB / 总计 34.36 GB",
        afterMetric: "可用 14.28 GB / 总计 34.36 GB",
        durationMs: 120
      )
    case .flushDnsCache:
      return MaintenanceTaskResult(
        taskID: .flushDnsCache,
        status: .succeeded,
        summary: "已刷新目录服务缓存并重载 mDNSResponder",
        detail: "dscacheutil -flushcache 与提权 mDNSResponder 重载均执行成功。",
        beforeMetric: "DNS 缓存待刷新",
        afterMetric: "DNS 缓存已完整刷新",
        durationMs: 95
      )
    default:
      let vol = targetVolume ?? "/"
      return MaintenanceTaskResult(
        taskID: .reindexSpotlight,
        status: .succeeded,
        summary: "已触发卷 \(vol) 的 Spotlight 索引重建",
        detail: "mdutil -E \(vol) 已通过管理员授权成功受理。",
        beforeMetric: "\(vol) · 已启用索引",
        afterMetric: "\(vol) · 已启用索引",
        durationMs: 110
      )
    }
  }

  /// 构造用户取消管理员授权弹窗时的模拟特权维护任务受控拦截回执。
  private static func buildMockCancelledAdminResult(
    taskID: MaintenanceTaskID,
    targetVolume: String?
  ) -> MaintenanceTaskResult {
    switch taskID {
    case .freeUpRam:
      return MaintenanceTaskResult(
        taskID: .freeUpRam,
        status: .blocked,
        summary: "已取消管理员授权，未执行 purge",
        detail: "未获得管理员授权，可重新运行并完成密码授权。",
        beforeMetric: "可用 12.88 GB / 总计 34.36 GB",
        afterMetric: "可用 12.88 GB / 总计 34.36 GB",
        durationMs: 24,
        requiresAdminElevation: true
      )
    case .flushDnsCache:
      return MaintenanceTaskResult(
        taskID: .flushDnsCache,
        status: .partial,
        summary: "已刷新用户目录缓存，已取消 mDNSResponder 管理员授权",
        detail: "dscacheutil -flushcache 已成功执行；未获得 mDNSResponder 重载授权。",
        beforeMetric: "DNS 缓存待刷新",
        afterMetric: "已刷新 dscacheutil（mDNSResponder 需提权）",
        durationMs: 28,
        requiresAdminElevation: true
      )
    default:
      let vol = targetVolume ?? "/"
      return MaintenanceTaskResult(
        taskID: .reindexSpotlight,
        status: .blocked,
        summary: "已取消管理员授权，未重建 Spotlight 索引",
        detail: "已校验目标卷 \(vol) 合法性；未获得管理员授权。",
        beforeMetric: "\(vol) · 已启用索引",
        durationMs: 22,
        requiresAdminElevation: true
      )
    }
  }

  /// 为单个模拟维护任务构造贴近真实行为的前后对比指标与结果回执。
  private static func buildMockMaintenanceResult(
    taskID: MaintenanceTaskID,
    targetVolume: String?,
    mailRunning: Bool
  ) -> MaintenanceTaskResult {
    switch taskID {
    case .freeUpRam, .flushDnsCache, .reindexSpotlight, .freeUpPurgeableSpace:
      return buildMockSystemMaintenanceResult(taskID: taskID, targetVolume: targetVolume)
    case .speedUpMail, .verifyStartupDisk, .repairHomePermissionsAndLaunchServices,
      .periodicMaintenance:
      return buildMockSafeMaintenanceResult(taskID: taskID, mailRunning: mailRunning)
    }
  }

  /// 构造需要管理员权限或快照复核的四项模拟维护结果回执。
  private static func buildMockSystemMaintenanceResult(
    taskID: MaintenanceTaskID,
    targetVolume: String?
  ) -> MaintenanceTaskResult {
    switch taskID {
    case .freeUpRam:
      return MaintenanceTaskResult(
        taskID: .freeUpRam,
        status: .blocked,
        summary: "需要管理员权限执行 purge",
        detail: "已采集实时前后内存统计；调用 /usr/sbin/purge 需要管理员权限，请在终端执行 `sudo /usr/sbin/purge`。",
        beforeMetric: "可用 12.88 GB / 总计 34.36 GB",
        afterMetric: "可用 12.88 GB / 总计 34.36 GB",
        durationMs: 28,
        requiresAdminElevation: true,
        logs: ["Unable to purge disk buffers: Operation not permitted"]
      )
    case .flushDnsCache:
      return MaintenanceTaskResult(
        taskID: .flushDnsCache,
        status: .partial,
        summary: "已刷新用户目录缓存，重载 mDNSResponder 需管理员权限",
        detail: "dscacheutil -flushcache 已成功执行；请在终端运行 `sudo /usr/bin/killall -HUP mDNSResponder`。",
        beforeMetric: "DNS 缓存待刷新",
        afterMetric: "已刷新 dscacheutil（mDNSResponder 需提权）",
        durationMs: 36,
        requiresAdminElevation: true,
        logs: ["$ /usr/bin/dscacheutil -flushcache", "killall: Operation not permitted"]
      )
    case .reindexSpotlight:
      let vol = targetVolume ?? "/"
      if vol.hasPrefix("/System") || vol.contains("..") {
        return MaintenanceTaskResult(
          taskID: .reindexSpotlight,
          status: .blocked,
          summary: "安全护栏已拦截非法或系统保留卷",
          detail: "禁止对 SIP 或系统保留卷执行 Spotlight 操作（\(vol)）",
          beforeMetric: "目标卷：\(vol)",
          durationMs: 4
        )
      }
      return MaintenanceTaskResult(
        taskID: .reindexSpotlight,
        status: .blocked,
        summary: "重建 Spotlight 索引需要管理员权限",
        detail: "已校验目标卷 \(vol) 合法性；请在终端运行 `sudo /usr/bin/mdutil -E \(vol)`。",
        beforeMetric: "\(vol) · 已启用索引",
        durationMs: 42,
        requiresAdminElevation: true
      )
    default:
      return MaintenanceTaskResult(
        taskID: .freeUpPurgeableSpace,
        status: .succeeded,
        summary: "已完成本地快照瘦身，可用空间变化 +1.20 GB",
        detail: "已通过 tmutil thinlocalsnapshots 安全请求 APFS 回收可清除空间。",
        beforeMetric: "可用 198.40 GB / 总计 500.00 GB",
        afterMetric: "可用 199.60 GB / 总计 500.00 GB",
        reclaimedBytes: 1_200_000_000,
        durationMs: 140
      )
    }
  }

  /// 构造四项安全推荐维护任务的模拟执行结果回执。
  private static func buildMockSafeMaintenanceResult(
    taskID: MaintenanceTaskID,
    mailRunning: Bool
  ) -> MaintenanceTaskResult {
    switch taskID {
    case .speedUpMail:
      if mailRunning {
        return MaintenanceTaskResult(
          taskID: .speedUpMail,
          status: .blocked,
          summary: "Apple Mail 正在运行，已安全阻止索引优化",
          detail: "请先退出 Apple Mail 再优化索引",
          logs: ["请先退出 Apple Mail 再优化索引"]
        )
      }
      return MaintenanceTaskResult(
        taskID: .speedUpMail,
        status: .succeeded,
        summary: "已完成 Mail 索引压缩，释放 42.6 MB",
        detail: "通过 SQLite VACUUM 重建并通过 PRAGMA integrity_check 完整性校验。",
        beforeMetric: "索引大小 186.4 MB",
        afterMetric: "索引大小 143.8 MB",
        reclaimedBytes: 42_600_000,
        durationMs: 112,
        logs: ["已创建 0700 私有备份", "VACUUM + integrity_check: ok"]
      )
    case .verifyStartupDisk:
      return MaintenanceTaskResult(
        taskID: .verifyStartupDisk,
        status: .succeeded,
        summary: "启动磁盘文件系统校验正常",
        detail: "严格只读执行 diskutil verifyVolume / 未发现文件系统错误。",
        beforeMetric: "启动卷 / 待只读校验",
        afterMetric: "启动磁盘文件系统校验正常",
        durationMs: 185
      )
    case .repairHomePermissionsAndLaunchServices:
      return MaintenanceTaskResult(
        taskID: .repairHomePermissionsAndLaunchServices,
        status: .succeeded,
        summary: "已重建用户域 Launch Services 并审计 11 项主目录权限（修复 0 项）",
        detail: "严格限定 -domain user 与当前用户 $HOME 顶层目录，未触碰系统域。",
        beforeMetric: "用户域 Launch Services + 主目录权限待审计",
        afterMetric: "审计 11 项，修复 0 项权限",
        durationMs: 92
      )
    default:
      return MaintenanceTaskResult(
        taskID: .periodicMaintenance,
        status: .succeeded,
        summary: "已完成现代定期维护：巡检 24 个诊断日志与 68 项用户缓存",
        detail: "已重置用户字体缓存并完成诊断日志轮转巡检，适配 macOS 15/26。",
        beforeMetric: "现代 macOS 字体缓存与用户日志巡检",
        afterMetric: "24 个日志（3 旧日志）· 68 项缓存",
        durationMs: 64
      )
    }
  }
}
