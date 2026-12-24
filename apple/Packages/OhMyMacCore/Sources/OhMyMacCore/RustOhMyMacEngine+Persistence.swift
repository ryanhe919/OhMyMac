// 通过 UniFFI 桥接持久化操作历史、跨模块忽略清单、扫描快照与智能养护偏好接口。

import Foundation
internal import OhMyMacCoreBindings

extension RustOhMyMacEngine {
  /// 持久化记录一条用户操作历史事件。
  public func recordActivity(_ event: NewActivityEvent) throws -> ActivityEvent {
    do {
      let saved = try handle.recordActivity(event: Self.toFfiNewActivity(event))
      return Self.mapActivityEvent(saved)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 按时间倒序分页读取操作历史记录。
  public func listActivities(limit: UInt32, module: ActivityModule?) throws -> [ActivityEvent] {
    do {
      let raw = try handle.listActivities(
        limit: limit,
        module: module.map(Self.toFfiActivityModule)
      )
      return raw.map(Self.mapActivityEvent)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 获取全部操作历史的累计释放空间与分模块汇总统计。
  public func activitySummary() throws -> ActivitySummary {
    do {
      return Self.mapActivitySummary(try handle.activitySummary())
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 清空全部持久化操作历史记录并返回移除数量。
  public func clearActivities() throws -> UInt64 {
    do {
      return try handle.clearActivities()
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 查询全部或指定作用域的全局忽略规则列表。
  public func listIgnoreRules(scope: IgnoreScope?) throws -> [IgnoreRule] {
    do {
      let raw = try handle.listIgnoreRules(scope: scope.map(Self.toFfiIgnoreScope))
      return raw.map(Self.mapIgnoreRule)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 新增或更新一条跨模块全局忽略规则。
  public func addIgnoreRule(_ rule: NewIgnoreRule) throws -> IgnoreRule {
    do {
      let saved = try handle.addIgnoreRule(rule: Self.toFfiNewIgnoreRule(rule))
      return Self.mapIgnoreRule(saved)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 按唯一标识移除一条全局忽略规则。
  public func removeIgnoreRule(id: String) throws -> Bool {
    do {
      return try handle.removeIgnoreRule(id: id)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 读取持久化的智能养护扫描偏好配置。
  public func smartCarePreferences() throws -> SmartCarePreferences {
    do {
      return Self.mapSmartCarePreferences(try handle.smartCarePreferences())
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 保存更新后的智能养护扫描偏好配置。
  public func saveSmartCarePreferences(
    _ preferences: SmartCarePreferences
  ) throws -> SmartCarePreferences {
    do {
      let saved = try handle.saveSmartCarePreferences(
        preferences: Self.toFfiSmartCarePreferences(preferences)
      )
      return Self.mapSmartCarePreferences(saved)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 从持久化快照加载最近一次已安装软件扫描结果。
  public func loadPersistedSoftwareSnapshot() throws -> [SoftwareItem] {
    do {
      return try handle.loadPersistedSoftwareSnapshot().map {
        Self.mapItem($0).withIndexedApplicationInfo()
      }
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 从持久化快照加载最近一次深度清理扫描报告。
  public func loadPersistedCleanupReport() throws -> CleanupScanReport? {
    do {
      return try handle.loadPersistedCleanupReport().map(Self.mapCleanupReport)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 将 FFI 活动模块枚举映射为 Swift 活动模块。
  static func mapActivityModule(_ raw: FfiActivityModule) -> ActivityModule {
    switch raw {
    case .smartCare: .smartCare
    case .cleanup: .cleanup
    case .protection: .protection
    case .performance: .performance
    case .applications: .applications
    case .clutter: .clutter
    case .spaceLens: .spaceLens
    case .cloud: .cloud
    case .email: .email
    case .system: .system
    }
  }

  /// 将 Swift 活动模块转换为 FFI 活动模块。
  static func toFfiActivityModule(_ value: ActivityModule) -> FfiActivityModule {
    switch value {
    case .smartCare: .smartCare
    case .cleanup: .cleanup
    case .protection: .protection
    case .performance: .performance
    case .applications: .applications
    case .clutter: .clutter
    case .spaceLens: .spaceLens
    case .cloud: .cloud
    case .email: .email
    case .system: .system
    }
  }

  /// 将 FFI 活动状态枚举映射为 Swift 活动状态。
  static func mapActivityStatus(_ raw: FfiActivityStatus) -> ActivityStatus {
    switch raw {
    case .succeeded: .succeeded
    case .partial: .partial
    case .failed: .failed
    case .cancelled: .cancelled
    }
  }

  /// 将 Swift 活动状态转换为 FFI 活动状态。
  static func toFfiActivityStatus(_ value: ActivityStatus) -> FfiActivityStatus {
    switch value {
    case .succeeded: .succeeded
    case .partial: .partial
    case .failed: .failed
    case .cancelled: .cancelled
    }
  }

  /// 将 FFI 活动历史事件映射为 Swift 活动事件模型。
  static func mapActivityEvent(_ raw: FfiActivityEvent) -> ActivityEvent {
    ActivityEvent(
      id: raw.id,
      module: mapActivityModule(raw.module),
      action: raw.action,
      title: raw.title,
      detail: raw.detail,
      reclaimedBytes: raw.reclaimedBytes,
      itemCount: raw.itemCount,
      status: mapActivityStatus(raw.status),
      createdAtEpochSecs: raw.createdAtEpochSecs
    )
  }

  /// 将 Swift 新增活动输入转换为 FFI 新增活动载荷。
  static func toFfiNewActivity(_ value: NewActivityEvent) -> FfiNewActivityEvent {
    FfiNewActivityEvent(
      module: toFfiActivityModule(value.module),
      action: value.action,
      title: value.title,
      detail: value.detail,
      reclaimedBytes: value.reclaimedBytes,
      itemCount: value.itemCount,
      status: toFfiActivityStatus(value.status)
    )
  }

  /// 将 FFI 活动汇总统计映射为 Swift 活动汇总模型。
  static func mapActivitySummary(_ raw: FfiActivitySummary) -> ActivitySummary {
    ActivitySummary(
      totalEvents: raw.totalEvents,
      totalReclaimedBytes: raw.totalReclaimedBytes,
      totalItemsProcessed: raw.totalItemsProcessed,
      lastActivityEpochSecs: raw.lastActivityEpochSecs,
      moduleTotals: raw.moduleTotals.map {
        ModuleActivityTotal(
          module: mapActivityModule($0.module),
          eventCount: $0.eventCount,
          reclaimedBytes: $0.reclaimedBytes
        )
      }
    )
  }

  /// 将 FFI 忽略作用域映射为 Swift 忽略作用域。
  static func mapIgnoreScope(_ raw: FfiIgnoreScope) -> IgnoreScope {
    switch raw {
    case .global: .global
    case .cleanup: .cleanup
    case .applications: .applications
    case .clutter: .clutter
    case .protection: .protection
    case .performance: .performance
    }
  }

  /// 将 Swift 忽略作用域转换为 FFI 忽略作用域。
  static func toFfiIgnoreScope(_ value: IgnoreScope) -> FfiIgnoreScope {
    switch value {
    case .global: .global
    case .cleanup: .cleanup
    case .applications: .applications
    case .clutter: .clutter
    case .protection: .protection
    case .performance: .performance
    }
  }

  /// 将 FFI 忽略匹配方式映射为 Swift 忽略匹配方式。
  static func mapIgnoreMatchKind(_ raw: FfiIgnoreMatchKind) -> IgnoreMatchKind {
    switch raw {
    case .pathPrefix: .pathPrefix
    case .exactId: .exactId
    }
  }

  /// 将 Swift 忽略匹配方式转换为 FFI 忽略匹配方式。
  static func toFfiIgnoreMatchKind(_ value: IgnoreMatchKind) -> FfiIgnoreMatchKind {
    switch value {
    case .pathPrefix: .pathPrefix
    case .exactId: .exactId
    }
  }

  /// 将 FFI 忽略规则映射为 Swift 忽略规则模型。
  static func mapIgnoreRule(_ raw: FfiIgnoreRule) -> IgnoreRule {
    IgnoreRule(
      id: raw.id,
      scope: mapIgnoreScope(raw.scope),
      matchKind: mapIgnoreMatchKind(raw.matchKind),
      target: raw.target,
      note: raw.note,
      createdAtEpochSecs: raw.createdAtEpochSecs
    )
  }

  /// 将 Swift 新增忽略规则输入转换为 FFI 载荷。
  static func toFfiNewIgnoreRule(_ value: NewIgnoreRule) -> FfiNewIgnoreRule {
    FfiNewIgnoreRule(
      scope: toFfiIgnoreScope(value.scope),
      matchKind: toFfiIgnoreMatchKind(value.matchKind),
      target: value.target,
      note: value.note
    )
  }

  /// 将 FFI 智能养护偏好配置映射为 Swift 模型。
  static func mapSmartCarePreferences(_ raw: FfiSmartCarePreferences) -> SmartCarePreferences {
    SmartCarePreferences(
      includeCleanup: raw.includeCleanup,
      includeProtection: raw.includeProtection,
      includePerformance: raw.includePerformance,
      includeUpdates: raw.includeUpdates,
      includeClutter: raw.includeClutter,
      deepScanEnabled: raw.deepScanEnabled
    )
  }

  /// 将 Swift 智能养护偏好配置转换为 FFI 载荷。
  static func toFfiSmartCarePreferences(_ value: SmartCarePreferences) -> FfiSmartCarePreferences {
    FfiSmartCarePreferences(
      includeCleanup: value.includeCleanup,
      includeProtection: value.includeProtection,
      includePerformance: value.includePerformance,
      includeUpdates: value.includeUpdates,
      includeClutter: value.includeClutter,
      deepScanEnabled: value.deepScanEnabled
    )
  }
}
