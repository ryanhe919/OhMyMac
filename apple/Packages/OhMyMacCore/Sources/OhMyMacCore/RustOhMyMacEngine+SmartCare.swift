// 通过 UniFFI 桥接智能养护五维编排扫描、快照恢复与 Mac 健康评分接口。

import Foundation
internal import OhMyMacCoreBindings

extension RustOhMyMacEngine {
  /// 异步执行智能养护五维编排扫描并实时回调统一扫描进度。
  public func runSmartCareScan(
    operationID: String?,
    preferences: SmartCarePreferences?,
    onProgress: (@Sendable (ScanProgressEvent) -> Void)?
  ) async throws -> SmartCareReport {
    let listener: ScanProgressListener? = onProgress.map { ProgressCallbackBridge(handler: $0) }
    do {
      let raw = try await handle.runSmartCareScan(
        operationId: operationID,
        preferences: preferences.map(Self.toFfiSmartCarePreferences),
        listener: listener
      )
      return Self.mapSmartCareReport(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 读取最近一次内存缓存或持久化落盘的智能养护扫描报告。
  public func lastSmartCareReport() throws -> SmartCareReport? {
    do {
      return try handle.getLastSmartCareReport().map(Self.mapSmartCareReport)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 裁剪缓存与持久化智能养护报告中已移除的安全条目并返回重算后的最新报告。
  public func pruneSmartCareReport(removedItemIDs: [String]) throws -> SmartCareReport? {
    do {
      return try handle.pruneSmartCareReport(removedItemIds: removedItemIDs).map(
        Self.mapSmartCareReport
      )
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 按已移除条目标识、规范路径与废纸篓清空信号统一对账并裁剪跨模块引擎缓存。
  public func reconcileRemovedPaths(
    removedIDs: [String],
    removedPaths: [String],
    trashEmptied: Bool
  ) throws -> SmartCareReport? {
    do {
      return try handle.reconcileRemovedPaths(
        removedIds: removedIDs,
        removedPaths: removedPaths,
        trashEmptied: trashEmptied
      ).map(Self.mapSmartCareReport)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 针对 iCloud 本地副本驱逐裁剪深度清理、智能养护与空间透镜缓存。
  public func reconcileEvictedCloudPaths(evictedPaths: [String]) throws -> SmartCareReport? {
    do {
      return try handle.reconcileEvictedCloudPaths(
        evictedPaths: evictedPaths
      ).map(Self.mapSmartCareReport)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 同步刷新智能养护中的安全、性能维护与更新维度卡片及最新健康评分。
  public func syncSmartCareLiveDimensions(
    invalidateOutdatedCache: Bool,
    resolvedUpdateCount: UInt32
  ) async throws -> SmartCareReport? {
    do {
      return try await handle.syncSmartCareLiveDimensions(
        invalidateOutdatedCache: invalidateOutdatedCache,
        resolvedUpdateCount: resolvedUpdateCount
      ).map(Self.mapSmartCareReport)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 将应用管理实时检测产出的权威软件总数与待更新标识同步至核心引擎并刷新智能养护报告。
  public func syncSmartCareSoftwareUpdates(
    installedCount: UInt32,
    outdatedIDs: [String]
  ) async throws -> SmartCareReport? {
    do {
      return try await handle.syncSmartCareSoftwareUpdates(
        installedCount: installedCount,
        outdatedIds: outdatedIDs
      ).map(Self.mapSmartCareReport)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 计算并返回当前透明可解释的 Mac 综合健康评分。
  public func macHealthScore() throws -> MacHealthScore {
    do {
      return Self.mapMacHealthScore(try handle.getMacHealthScore())
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 将 FFI 智能养护维度枚举映射为 Swift 枚举。
  static func mapSmartCareDimension(_ raw: FfiSmartCareDimension) -> SmartCareDimension {
    switch raw {
    case .clean: .clean
    case .protect: .protect
    case .speedUp: .speedUp
    case .update: .update
    case .declutter: .declutter
    }
  }

  /// 将 FFI 智能养护维度状态枚举映射为 Swift 枚举。
  static func mapSmartCareDimensionStatus(
    _ raw: FfiSmartCareDimensionStatus
  ) -> SmartCareDimensionStatus {
    switch raw {
    case .clean: .clean
    case .actionable: .actionable
    case .plannedSlot: .plannedSlot
    case .skipped: .skipped
    case .unavailable: .unavailable
    }
  }

  /// 将 FFI 智能养护维度卡片记录映射为 Swift 卡片模型。
  static func mapSmartCareCard(_ raw: FfiSmartCareCard) -> SmartCareCard {
    SmartCareCard(
      dimension: mapSmartCareDimension(raw.dimension),
      status: mapSmartCareDimensionStatus(raw.status),
      headline: raw.headline,
      detail: raw.detail,
      reclaimableBytes: raw.reclaimableBytes,
      safeReclaimableBytes: raw.safeReclaimableBytes,
      issueCount: raw.issueCount,
      safeItemCount: raw.safeItemCount,
      targetSection: raw.targetSection
    )
  }

  /// 将 FFI 健康评级枚举映射为 Swift 健康评级枚举。
  static func mapHealthGrade(_ raw: FfiHealthGrade) -> HealthGrade {
    switch raw {
    case .excellent: .excellent
    case .good: .good
    case .fair: .fair
    case .needsAttention: .needsAttention
    }
  }

  /// 将 FFI 综合健康评分记录映射为 Swift 健康评分模型。
  static func mapMacHealthScore(_ raw: FfiMacHealthScore) -> MacHealthScore {
    MacHealthScore(
      score: raw.score,
      grade: mapHealthGrade(raw.grade),
      summary: raw.summary,
      factors: raw.factors.map {
        HealthScoreFactor(
          key: $0.key,
          title: $0.title,
          impact: $0.impact,
          detail: $0.detail
        )
      }
    )
  }

  /// 将 FFI 建议优先级枚举映射为 Swift 建议优先级枚举。
  static func mapRecommendationPriority(
    _ raw: FfiRecommendationPriority
  ) -> RecommendationPriority {
    switch raw {
    case .high: .high
    case .medium: .medium
    case .low: .low
    }
  }

  /// 将 FFI 智能养护建议记录映射为 Swift 建议模型。
  static func mapSmartCareRecommendation(
    _ raw: FfiSmartCareRecommendation
  ) -> SmartCareRecommendation {
    SmartCareRecommendation(
      id: raw.id,
      priority: mapRecommendationPriority(raw.priority),
      title: raw.title,
      detail: raw.detail,
      targetSection: raw.targetSection
    )
  }

  /// 将 FFI 智能养护扫描报告映射为 Swift 完整报告模型。
  static func mapSmartCareReport(_ raw: FfiSmartCareReport) -> SmartCareReport {
    SmartCareReport(
      cards: raw.cards.map(mapSmartCareCard),
      healthScore: mapMacHealthScore(raw.healthScore),
      totalReclaimableBytes: raw.totalReclaimableBytes,
      safeReclaimableBytes: raw.safeReclaimableBytes,
      totalIssueCount: raw.totalIssueCount,
      safeActionableItemIDs: raw.safeActionableItemIds,
      cleanupReport: raw.cleanupReport.map(mapCleanupReport),
      recommendations: raw.recommendations.map(mapSmartCareRecommendation),
      scannedAtEpochSecs: raw.scannedAtEpochSecs,
      durationMs: raw.durationMs
    )
  }
}
