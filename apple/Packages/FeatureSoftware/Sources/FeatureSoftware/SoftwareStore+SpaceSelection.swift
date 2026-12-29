// 全局空间清理的搜索过滤、安全默认勾选、去重选择集合与孤立分组 AI 查询键映射逻辑。

import Foundation
import OhMyMacCore

extension SoftwareStore {
  /// 计算全局空间报告中默认可安全勾选的清理文件标识集合。
  public static func defaultSafeSpaceSelection(
    from report: GlobalSpaceReport,
    includeSystem: Bool
  ) -> Set<String> {
    var ids = Set<String>()
    for summary in report.appCacheSummaries {
      if !includeSystem && summary.isProtected { continue }
      for art in summary.artifacts where art.safeToClean && art.isSelectableForRemoval {
        ids.insert(art.id)
      }
    }
    for quick in report.quickCleanItems where quick.safeToClean && quick.isSelectableForRemoval {
      ids.insert(quick.id)
    }
    for group in report.orphanGroups where group.confidence == .exact {
      for art in group.artifacts where art.safeToClean && art.isSelectableForRemoval {
        ids.insert(art.id)
      }
    }
    return ids
  }

  /// 一键勾选当前全局空间报告中所有安全可清理项目。
  public func selectAllSafeSpaceItems() {
    guard let report = spaceReport else { return }
    selectedSpaceArtifactIDs = Self.defaultSafeSpaceSelection(
      from: report,
      includeSystem: includeSystemAppCaches
    )
  }

  /// 按可选搜索关键字返回当前全局空间报告中匹配的孤立残留分组列表。
  public func filteredSpaceOrphans(query: String? = nil) -> [OrphanLeftoverGroup] {
    guard let report = spaceReport else { return [] }
    let trimmed = normalizedSpaceQuery(query)
    guard !trimmed.isEmpty else { return report.orphanGroups }
    return report.orphanGroups.filter {
      $0.inferredName.localizedCaseInsensitiveContains(trimmed)
        || ($0.bundleID?.localizedCaseInsensitiveContains(trimmed) ?? false)
        || $0.artifacts.contains { $0.path.localizedCaseInsensitiveContains(trimmed) }
    }
  }

  /// 按可选搜索关键字返回当前全局空间报告中匹配的快捷清理缓存项列表。
  public func filteredSpaceQuickItems(query: String? = nil) -> [AssociatedArtifact] {
    guard let report = spaceReport else { return [] }
    let trimmed = normalizedSpaceQuery(query)
    guard !trimmed.isEmpty else { return report.quickCleanItems }
    return report.quickCleanItems.filter {
      $0.displayName.localizedCaseInsensitiveContains(trimmed)
        || $0.path.localizedCaseInsensitiveContains(trimmed)
    }
  }

  /// 按系统缓存开关与可选搜索关键字返回当前全局空间报告中匹配的应用缓存汇总列表。
  public func filteredSpaceAppCaches(query: String? = nil) -> [AppCacheSummary] {
    guard let report = spaceReport else { return [] }
    let trimmed = normalizedSpaceQuery(query)
    return report.appCacheSummaries.filter { summary in
      if !includeSystemAppCaches && summary.isProtected { return false }
      guard !trimmed.isEmpty else { return true }
      return summary.appName.localizedCaseInsensitiveContains(trimmed)
        || summary.categoriesSummary.localizedCaseInsensitiveContains(trimmed)
    }
  }

  /// 汇总当前全局空间清理页全部或按搜索关键字过滤后的去重可选文件列表。
  public func allSelectableSpaceArtifacts(matching query: String? = nil) -> [AssociatedArtifact] {
    guard spaceReport != nil else { return [] }
    var map: [String: AssociatedArtifact] = [:]
    for summary in filteredSpaceAppCaches(query: query) {
      for art in summary.artifacts { map[art.id] = art }
    }
    for quick in filteredSpaceQuickItems(query: query) {
      map[quick.id] = quick
    }
    for group in filteredSpaceOrphans(query: query) {
      for art in group.artifacts { map[art.id] = art }
    }
    return Array(map.values)
  }

  /// 返回当前勾选且未被升级锁定保护的全局空间清理文件列表，支持按搜索关键字收敛范围。
  public func selectedSpaceArtifacts(matching query: String? = nil) -> [AssociatedArtifact] {
    allSelectableSpaceArtifacts(matching: query).filter { art in
      if isHomebrewCacheProtected && art.category == .homebrewCache {
        return false
      }
      return selectedSpaceArtifactIDs.contains(art.id)
    }
  }

  /// 为孤立残留子文件构造指向其所属孤立分组标识的 AI 结论查询键映射表。
  func orphanAILookupMap(for artifacts: [AssociatedArtifact]) -> [String: String] {
    guard let groups = spaceReport?.orphanGroups, !groups.isEmpty else { return [:] }
    let targetIDs = Set(artifacts.map(\.id))
    var mapping: [String: String] = [:]
    for group in groups {
      for art in group.artifacts where targetIDs.contains(art.id) {
        mapping[art.id] = group.id
      }
    }
    return mapping
  }

  /// 清理并规整空间搜索关键字的首尾空白字符。
  private func normalizedSpaceQuery(_ query: String?) -> String {
    (query ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
  }
}
