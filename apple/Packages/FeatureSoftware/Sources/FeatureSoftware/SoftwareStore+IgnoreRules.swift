// 桥接软件更新忽略规则与持久化 SQLite 应用忽略规则，实现跨模块双向同步与匹配。

import Foundation
import OhMyMacCore

extension SoftwareStore {
  /// 返回软件条目写入持久化应用忽略清单时使用的规范唯一目标标识。
  public static func canonicalApplicationIgnoreTarget(for item: SoftwareItem) -> String {
    if item.source == .appStore, let masAppID = item.masAppID {
      return "mas:\(masAppID)"
    }
    return item.stableRuleKey
  }

  /// 生成用于与 SQLite 应用或全局忽略规则比对的全部规范化候选项标识集合。
  public static func applicationIgnoreCandidateKeys(for item: SoftwareItem) -> Set<String> {
    var keys: Set<String> = [
      canonicalApplicationIgnoreTarget(for: item).lowercased(),
      item.stableRuleKey.lowercased(),
      item.id.lowercased(),
    ]
    if let token = item.brewToken?.trimmingCharacters(in: .whitespacesAndNewlines), !token.isEmpty {
      keys.insert(token.lowercased())
    }
    if let bid = item.bundleID?.trimmingCharacters(in: .whitespacesAndNewlines), !bid.isEmpty {
      keys.insert(bid.lowercased())
    }
    if let masAppID = item.masAppID {
      keys.insert("mas:\(masAppID)")
      keys.insert("\(masAppID)")
    }
    return keys
  }

  /// 判断单条持久化忽略规则在应用或全局作用域下是否命中指定软件条目。
  public static func matchesSQLiteIgnoreRule(_ rule: IgnoreRule, for item: SoftwareItem) -> Bool {
    guard rule.scope == .global || rule.scope == .applications else { return false }
    let trimmed = rule.target.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return false }

    switch rule.matchKind {
    case .exactId:
      let lowered = trimmed.lowercased()
      if applicationIgnoreCandidateKeys(for: item).contains(lowered) {
        return true
      }
      return trimmed == item.id || trimmed == item.installPath
    case .pathPrefix:
      let normalizedTarget = normalizeIgnorePathPrefix(trimmed)
      guard !normalizedTarget.isEmpty else { return false }
      let targetSet: Set<String> = [normalizedTarget]
      if WorkspacePathMatcher.matches(item.installPath, against: targetSet) {
        return true
      }
      if let resolved = item.resolvedPath {
        return WorkspacePathMatcher.matches(resolved, against: targetSet)
      }
      return false
    }
  }

  /// 判断外部忽略规则目标字符串是否对应指定软件条目（用于移除规则时双向清理本地规则）。
  static func targetMatchesSoftwareItem(_ rawTarget: String, item: SoftwareItem) -> Bool {
    let trimmed = rawTarget.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return false }
    if applicationIgnoreCandidateKeys(for: item).contains(trimmed.lowercased()) {
      return true
    }
    let normalizedTarget = normalizeIgnorePathPrefix(trimmed)
    guard !normalizedTarget.isEmpty else { return false }
    let targetSet: Set<String> = [normalizedTarget]
    if WorkspacePathMatcher.matches(item.installPath, against: targetSet) {
      return true
    }
    if let resolved = item.resolvedPath {
      return WorkspacePathMatcher.matches(resolved, against: targetSet)
    }
    return false
  }

  /// 将 SQLite 中持久化的应用及全局忽略规则叠加到软件更新检测状态映射中。
  func applySQLiteApplicationIgnoreRules(
    to statuses: [SoftwareItem.ID: SoftwareUpdateStatus]
  ) -> [SoftwareItem.ID: SoftwareUpdateStatus] {
    let appRules = (try? engine.listIgnoreRules(scope: .applications)) ?? []
    let globalRules = (try? engine.listIgnoreRules(scope: .global)) ?? []
    let combined = appRules + globalRules
    guard !combined.isEmpty else { return statuses }

    var merged = statuses
    for item in items {
      guard case .updateAvailable(let latest, let channel, _, _, _, _) = merged[item.id] else {
        continue
      }
      if let matched = combined.first(where: { Self.matchesSQLiteIgnoreRule($0, for: item) }) {
        let syntheticRule = UserUpdateRule(
          targetKey: matched.target,
          appName: item.name,
          kind: .ignoreAll
        )
        merged[item.id] = .ignored(
          latestVersion: latest,
          channel: channel,
          rule: syntheticRule
        )
      }
    }
    return merged
  }

  /// 将指定软件的全部更新忽略规则镜像写入持久化 SQLite 应用忽略清单并返回规范目标键。
  @discardableResult
  func mirrorIgnoreAllRuleToSQLite(for item: SoftwareItem) -> String {
    let target = Self.canonicalApplicationIgnoreTarget(for: item)
    _ = try? engine.addIgnoreRule(
      NewIgnoreRule(
        scope: .applications,
        matchKind: .exactId,
        target: target,
        note: item.name
      )
    )
    return target
  }

  /// 从持久化 SQLite 应用忽略清单中移除与指定软件匹配的全部规则并返回已移除目标集合。
  func removeMirroredIgnoreRulesFromSQLite(for item: SoftwareItem) -> Set<String> {
    let appRules = (try? engine.listIgnoreRules(scope: .applications)) ?? []
    var removedTargets = Set<String>()
    for rule in appRules where Self.matchesSQLiteIgnoreRule(rule, for: item) {
      if (try? engine.removeIgnoreRule(id: rule.id)) == true {
        removedTargets.insert(rule.target)
      }
    }
    return removedTargets
  }

  /// 响应外部忽略规则增删事件：清理被外部移除的镜像本地规则并刷新更新状态。
  func handleExternalIgnoreRulesMutation(removedTargets: Set<String>) {
    if !removedTargets.isEmpty {
      for item in items
      where removedTargets.contains(where: { Self.targetMatchesSoftwareItem($0, item: item) }) {
        updateRulesStore.removeRule(for: item.stableRuleKey)
      }
    }
    if !updateStatuses.isEmpty {
      let updated = applySQLiteApplicationIgnoreRules(to: updateStatuses)
      updateStatuses = updated
      for (id, status) in updated where status.isMutedOrPinned {
        selectedUpdateAppIDs.remove(id)
      }
    }
    guard !items.isEmpty else { return }
    Task { @MainActor [weak self] in
      await self?.checkUpdates()
    }
  }

  /// 展开波浪号前缀并将绝对路径标准化用于路径前缀忽略匹配。
  private static func normalizeIgnorePathPrefix(_ raw: String) -> String {
    let expanded: String
    if raw == "~" {
      expanded = FileManager.default.homeDirectoryForCurrentUser.path
    } else if raw.hasPrefix("~/") {
      let home = FileManager.default.homeDirectoryForCurrentUser.path
      expanded = home + String(raw.dropFirst())
    } else {
      expanded = raw
    }
    guard expanded.hasPrefix("/") else { return "" }
    let normalized = WorkspacePathMatcher.normalize(expanded)
    return normalized == "/" ? "" : normalized
  }
}
