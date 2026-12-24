// 为模拟引擎提供内存态活动历史、全局忽略清单与智能养护偏好的预置数据和读写实现。

import Foundation

extension MockOhMyMacEngine {
  public static let sampleActivityEvents: [ActivityEvent] = [  // 预置的活动历史示例记录列表
    ActivityEvent(
      id: "act:sample:1",
      module: .cleanup,
      action: "deep_cleanup",
      title: "深度清理缓存与休眠构建产物",
      detail: "已移入废纸篓 14 项",
      reclaimedBytes: 4_820_000_000,
      itemCount: 14,
      status: .succeeded,
      createdAtEpochSecs: 1_766_500_000
    ),
    ActivityEvent(
      id: "act:sample:2",
      module: .applications,
      action: "app_upgrade",
      title: "批量升级 Homebrew 应用",
      detail: "已更新 3 款应用",
      reclaimedBytes: 310_000_000,
      itemCount: 3,
      status: .succeeded,
      createdAtEpochSecs: 1_766_410_000
    ),
  ]

  public static let sampleIgnoreRules: [IgnoreRule] = [  // 预置的跨模块忽略规则示例列表
    IgnoreRule(
      id: "ign:sample:1",
      scope: .global,
      matchKind: .pathPrefix,
      target: "/Users/demo/Projects/production-service",
      note: "核心生产服务仓库",
      createdAtEpochSecs: 1_766_300_000
    ),
    IgnoreRule(
      id: "ign:sample:2",
      scope: .cleanup,
      matchKind: .exactId,
      target: "docker:image:postgres:16",
      note: "本地常驻基础镜像",
      createdAtEpochSecs: 1_766_200_000
    ),
  ]

  /// 向内存模拟引擎记录一条活动历史事件。
  public func recordActivity(_ event: NewActivityEvent) throws -> ActivityEvent {
    let trimmedAction = event.action.trimmingCharacters(in: .whitespacesAndNewlines)
    let trimmedTitle = event.title.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmedAction.isEmpty, !trimmedTitle.isEmpty else {
      throw OhMyMacEngineError.invalidArgument("activity action and title cannot be empty")
    }
    let created = ActivityEvent(
      id: "act:mock:\(UUID().uuidString.prefix(8))",
      module: event.module,
      action: trimmedAction,
      title: trimmedTitle,
      detail: event.detail,
      reclaimedBytes: event.reclaimedBytes,
      itemCount: event.itemCount,
      status: event.status,
      createdAtEpochSecs: Int64(Date().timeIntervalSince1970)
    )
    stateLock.withLock {
      mockActivityEvents.insert(created, at: 0)
    }
    return created
  }

  /// 按时间倒序读取内存模拟引擎中的活动历史记录。
  public func listActivities(limit: UInt32, module: ActivityModule?) throws -> [ActivityEvent] {
    let snapshot = stateLock.withLock { mockActivityEvents }
    let filtered =
      module.map { target in snapshot.filter { $0.module == target } }
      ?? snapshot
    let cap = limit == 0 ? 50 : Int(limit)
    return Array(filtered.prefix(cap))
  }

  /// 计算内存模拟引擎中全部活动历史的累计统计摘要。
  public func activitySummary() throws -> ActivitySummary {
    let snapshot = stateLock.withLock { mockActivityEvents }
    var totalReclaimed: UInt64 = 0
    var totalItems: UInt64 = 0
    var byModule: [ActivityModule: (count: UInt32, bytes: UInt64)] = [:]
    var latest: Int64?

    for event in snapshot {
      totalReclaimed += event.reclaimedBytes
      totalItems += UInt64(event.itemCount)
      if let currentLatest = latest {
        latest = max(currentLatest, event.createdAtEpochSecs)
      } else {
        latest = event.createdAtEpochSecs
      }
      let existing = byModule[event.module] ?? (0, 0)
      byModule[event.module] = (existing.count + 1, existing.bytes + event.reclaimedBytes)
    }

    let totals =
      byModule
      .map {
        ModuleActivityTotal(
          module: $0.key, eventCount: $0.value.count, reclaimedBytes: $0.value.bytes)
      }
      .sorted { $0.reclaimedBytes > $1.reclaimedBytes }

    return ActivitySummary(
      totalEvents: UInt32(snapshot.count),
      totalReclaimedBytes: totalReclaimed,
      totalItemsProcessed: totalItems,
      lastActivityEpochSecs: latest,
      moduleTotals: totals
    )
  }

  /// 清空内存模拟引擎中的全部活动历史记录。
  public func clearActivities() throws -> UInt64 {
    stateLock.withLock {
      let count = UInt64(mockActivityEvents.count)
      mockActivityEvents.removeAll()
      return count
    }
  }

  /// 读取内存模拟引擎中的全局忽略规则列表。
  public func listIgnoreRules(scope: IgnoreScope?) throws -> [IgnoreRule] {
    let snapshot = stateLock.withLock { mockIgnoreRules }
    guard let scope else { return snapshot }
    return snapshot.filter { $0.scope == scope }
  }

  /// 幂等写入或更新内存模拟引擎中的单条忽略规则。
  public func addIgnoreRule(_ rule: NewIgnoreRule) throws -> IgnoreRule {
    let raw = rule.target.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !raw.isEmpty else {
      throw OhMyMacEngineError.invalidArgument("ignore target cannot be empty")
    }
    let normalized =
      rule.matchKind == .pathPrefix
      ? raw.replacingOccurrences(of: "/+$", with: "", options: .regularExpression)
      : raw
    guard !normalized.isEmpty else {
      throw OhMyMacEngineError.invalidArgument("root directory cannot be ignored")
    }
    return stateLock.withLock {
      if let existing = mockIgnoreRules.first(where: {
        $0.scope == rule.scope && $0.matchKind == rule.matchKind && $0.target == normalized
      }) {
        return existing
      }
      let created = IgnoreRule(
        id: "ign:mock:\(UUID().uuidString.prefix(8))",
        scope: rule.scope,
        matchKind: rule.matchKind,
        target: normalized,
        note: rule.note?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty,
        createdAtEpochSecs: Int64(Date().timeIntervalSince1970)
      )
      mockIgnoreRules.insert(created, at: 0)
      return created
    }
  }

  /// 按唯一标识移除内存模拟引擎中的忽略规则。
  public func removeIgnoreRule(id: String) throws -> Bool {
    stateLock.withLock {
      let before = mockIgnoreRules.count
      mockIgnoreRules.removeAll { $0.id == id }
      return mockIgnoreRules.count < before
    }
  }

  /// 读取内存模拟引擎中的智能养护偏好配置。
  public func smartCarePreferences() throws -> SmartCarePreferences {
    stateLock.withLock { mockSmartCarePreferences }
  }

  /// 更新内存模拟引擎中的智能养护偏好配置。
  public func saveSmartCarePreferences(
    _ preferences: SmartCarePreferences
  ) throws -> SmartCarePreferences {
    stateLock.withLock {
      mockSmartCarePreferences = preferences
      return preferences
    }
  }

  /// 读取内存模拟引擎的软件快照缓存列表。
  public func loadPersistedSoftwareSnapshot() throws -> [SoftwareItem] {
    cachedSoftware()
  }

  /// 读取内存模拟引擎的深度清理快照报告。
  public func loadPersistedCleanupReport() throws -> CleanupScanReport? {
    cachedCleanupReport()
  }
}

extension String {
  /// 当字符串为空时返回空值，否则返回原字符串。
  fileprivate var nilIfEmpty: String? {
    isEmpty ? nil : self
  }
}
