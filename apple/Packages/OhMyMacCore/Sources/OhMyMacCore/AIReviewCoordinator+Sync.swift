// 为 AIReviewCoordinator 提供跨模块状态变更总线订阅与受影响业务域缓存精准裁剪和失效能力。

import Foundation

extension AIReviewCoordinator {
  private static let fileBackedDomains: Set<AIReviewDomain> = [  // 受本地文件系统路径变更影响的 AI 复核业务域集合
    .deepCleanup,
    .softwareLeftovers,
    .clutterSimilarImages,
    .clutterFiles,
    .protectionMalware,
    .protectionPrivacy,
    .spaceLens,
    .cloudAndEmail,
  ]

  /// 订阅跨模块状态变更总线以在文件清理、卸载、权限变更、忽略规则更新与卷弹出后失效陈旧复核结论。
  func subscribeToWorkspaceMutations() {
    mutationBus.subscribe(owner: self) { [weak self] event in
      self?.handleWorkspaceMutation(event)
    }
  }

  /// 写入或清除指定作用域的批次摘要并同步维护默认域映射以保持源码兼容。
  func setScopedBatchSummary(
    _ summary: String?,
    for domain: AIReviewDomain,
    resolvedScope: String
  ) {
    if let summary {
      scopedBatchSummaries[resolvedScope] = summary
    } else {
      scopedBatchSummaries.removeValue(forKey: resolvedScope)
    }
    if resolvedScope == domain.rawValue {
      if let summary {
        domainBatchSummaries[domain] = summary
      } else {
        domainBatchSummaries.removeValue(forKey: domain)
      }
    }
  }

  /// 写入或清除指定作用域的错误消息并同步维护默认域映射以保持源码兼容。
  func setScopedError(
    _ message: String?,
    for domain: AIReviewDomain,
    resolvedScope: String
  ) {
    if let message {
      scopedErrors[resolvedScope] = message
    } else {
      scopedErrors.removeValue(forKey: resolvedScope)
    }
    if resolvedScope == domain.rawValue {
      if let message {
        domainErrors[domain] = message
      } else {
        domainErrors.removeValue(forKey: domain)
      }
    }
  }

  /// 清除全应用所有缓存的复核结论、路径索引、批次摘要与域错误并递增全局失效代际。
  func invalidateAllCachedVerdicts() {
    globalInvalidationGeneration &+= 1
    verdictsByKey.removeAll()
    verdictPathsByKey.removeAll()
    domainBatchSummaries.removeAll()
    scopedBatchSummaries.removeAll()
    domainErrors.removeAll()
    scopedErrors.removeAll()
  }

  /// 清除单个规范作用域下的全部复核结论、批次摘要与错误并递增该作用域失效代际。
  func invalidateScope(_ resolvedScope: String) {
    invalidationGenerationByScope[resolvedScope, default: 0] &+= 1
    let prefix = "\(resolvedScope)::"
    verdictsByKey = verdictsByKey.filter { !$0.key.hasPrefix(prefix) }
    verdictPathsByKey = verdictPathsByKey.filter { !$0.key.hasPrefix(prefix) }
    scopedBatchSummaries.removeValue(forKey: resolvedScope)
    scopedErrors.removeValue(forKey: resolvedScope)
    if let domain = AIReviewDomain(rawValue: resolvedScope) {
      domainBatchSummaries.removeValue(forKey: domain)
      domainErrors.removeValue(forKey: domain)
    }
  }

  /// 清除指定业务域及其全部隔离子作用域下的复核结论、批次摘要与错误。
  func invalidateDomain(_ domain: AIReviewDomain) {
    let base = domain.rawValue
    let subPrefix = "\(base)#"
    let affectedScopes = Set(
      [base]
        + scopedBatchSummaries.keys.filter { $0.hasPrefix(subPrefix) }
        + scopedErrors.keys.filter { $0.hasPrefix(subPrefix) }
        + activeReviewCountsByScope.keys.filter { $0.hasPrefix(subPrefix) }
        + verdictsByKey.keys.compactMap { Self.resolvedScope(fromVerdictKey: $0) }
        .filter { $0.hasPrefix(subPrefix) }
    )
    for scope in affectedScopes {
      invalidationGenerationByScope[scope, default: 0] &+= 1
    }
    verdictsByKey = verdictsByKey.filter { key, _ in
      Self.domain(fromVerdictKey: key) != domain
    }
    verdictPathsByKey = verdictPathsByKey.filter { key, _ in
      Self.domain(fromVerdictKey: key) != domain
    }
    scopedBatchSummaries = scopedBatchSummaries.filter { scope, _ in
      Self.domain(fromResolvedScope: scope) != domain
    }
    scopedErrors = scopedErrors.filter { scope, _ in
      Self.domain(fromResolvedScope: scope) != domain
    }
    domainBatchSummaries.removeValue(forKey: domain)
    domainErrors.removeValue(forKey: domain)
  }

  /// 从已规范化的作用域键中提取对应的业务域枚举值。
  static func domain(fromResolvedScope resolvedScope: String) -> AIReviewDomain? {
    let base = resolvedScope.split(separator: "#", maxSplits: 1).first.map(String.init) ?? ""
    return AIReviewDomain(rawValue: base)
  }

  /// 从已规范化的作用域键 `domain#subScope` 中提取子作用域后缀（默认域返回 nil）。
  static func subScope(fromResolvedScope resolvedScope: String) -> String? {
    guard let hashIdx = resolvedScope.firstIndex(of: "#") else { return nil }
    let suffix = String(resolvedScope[resolvedScope.index(after: hashIdx)...])
    return suffix.isEmpty ? nil : suffix
  }

  /// 从缓存复合键 `scopeKey::itemID` 中提取规范化作用域键。
  static func resolvedScope(fromVerdictKey key: String) -> String? {
    guard let range = key.range(of: "::") else { return nil }
    return String(key[..<range.lowerBound])
  }

  /// 从缓存复合键 `scopeKey::itemID` 中提取对应的业务域枚举值。
  static func domain(fromVerdictKey key: String) -> AIReviewDomain? {
    guard let scope = resolvedScope(fromVerdictKey: key) else { return nil }
    return domain(fromResolvedScope: scope)
  }

  /// 按跨模块事件语义分发精确条目裁剪或受影响业务域失效逻辑。
  private func handleWorkspaceMutation(_ event: WorkspaceMutationEvent) {
    switch event {
    case .filesRemoved(let source, let itemIDs, let paths, _):
      handleFilesRemoved(source: source, itemIDs: itemIDs, paths: paths)
    case .cloudFilesEvicted(let paths):
      handleCloudFilesEvicted(paths: paths)
    case .trashEmptied(_, let volumePaths):
      handleTrashEmptied(volumePaths: volumePaths)
    case .softwareChanged(_, let removedPaths, _):
      handleSoftwareChanged(removedPaths: removedPaths)
    case .softwareUpdatesSynced:
      invalidateDomain(.smartCareSummary)
    case .tccPermissionsChanged:
      invalidateDomains([.protectionPermissions, .smartCareSummary])
    case .launchItemsChanged:
      invalidateDomains([.performanceStartupAndProcesses, .softwareExtensions, .smartCareSummary])
    case .maintenanceCompleted:
      invalidateDomains([.performanceStartupAndProcesses, .deepCleanup, .smartCareSummary])
    case .malwareStateChanged(_, let removedPaths):
      invalidateDomains([.protectionMalware, .smartCareSummary])
      pruneMatchingVerdicts(
        in: [.deepCleanup, .spaceLens, .clutterFiles, .softwareLeftovers],
        itemIDs: [],
        normalizedPaths: WorkspacePathMatcher.normalizeSet(removedPaths)
      )
    case .privacyCleaned:
      invalidateDomains([.protectionPrivacy, .smartCareSummary])
    case .browserCareChanged:
      invalidateDomains([
        .protectionPrivacy, .softwareExtensions, .deepCleanup, .smartCareSummary,
      ])
    case .ignoreRulesChanged(let addedTargets):
      handleIgnoreRulesChanged(addedTargets: addedTargets, removedTargets: [], scope: nil)
    case .ignoreRulesUpdated(_, let scope, let addedTargets, let removedTargets):
      handleIgnoreRulesChanged(
        addedTargets: addedTargets,
        removedTargets: removedTargets,
        scope: scope
      )
    case .backgroundSmartCareScanCompleted:
      invalidateDomain(.smartCareSummary)
    case .remoteCloudChanged:
      invalidateRemoteCloudScopes()
    case .volumeEjected(_, let mountPaths):
      handleVolumeEjected(mountPaths: mountPaths)
    case .processTerminated:
      invalidateDomain(.performanceStartupAndProcesses)
    case .activityRecorded:
      break
    }
  }

  /// 处理物理文件删除事件：精确裁剪命中的条目结论、清理来源域未知路径条目并失效智能养护总览。
  private func handleFilesRemoved(
    source: WorkspaceMutationSource,
    itemIDs: Set<String>,
    paths: Set<String>
  ) {
    let normalizedPaths = WorkspacePathMatcher.normalizeSet(paths)
    pruneMatchingVerdicts(
      in: Self.fileBackedDomains,
      itemIDs: itemIDs,
      normalizedPaths: normalizedPaths
    )
    let sourceDomains = Self.primaryDomains(for: source)
    if !sourceDomains.isEmpty {
      prunePathlessVerdictsAndClearSummaries(in: sourceDomains)
    }
    invalidateDomain(.smartCareSummary)
  }

  /// 处理 iCloud 本地副本驱逐事件：裁剪受影响云盘与空间路径结论并失效关联摘要。
  private func handleCloudFilesEvicted(paths: Set<String>) {
    let normalizedPaths = WorkspacePathMatcher.normalizeSet(paths)
    pruneMatchingVerdicts(
      in: [.cloudAndEmail, .spaceLens, .clutterFiles, .deepCleanup],
      itemIDs: [],
      normalizedPaths: normalizedPaths
    )
    invalidateNonMailCloudScopesIfPathless()
    invalidateDomain(.smartCareSummary)
  }

  /// 处理清倒废纸篓事件：失效深度清理、空间透镜与智能养护并裁剪卷路径命中条目。
  private func handleTrashEmptied(volumePaths: Set<String>) {
    let normalizedVolumes = WorkspacePathMatcher.normalizeSet(volumePaths)
    pruneMatchingVerdicts(
      in: Self.fileBackedDomains,
      itemIDs: [],
      normalizedPaths: normalizedVolumes
    )
    invalidateDomains([.deepCleanup, .spaceLens, .smartCareSummary])
  }

  /// 处理软件安装卸载或更新变更事件：失效软件相关全部复核域及关联文件系统域命中项。
  private func handleSoftwareChanged(removedPaths: Set<String>) {
    invalidateDomains([
      .softwareLeftovers,
      .softwareSecurity,
      .softwareExtensions,
      .protectionPermissions,
      .performanceStartupAndProcesses,
      .smartCareSummary,
    ])
    let normalized = WorkspacePathMatcher.normalizeSet(removedPaths)
    if !normalized.isEmpty {
      pruneMatchingVerdicts(
        in: [.deepCleanup, .spaceLens, .clutterFiles],
        itemIDs: [],
        normalizedPaths: normalized
      )
    }
  }

  /// 处理忽略规则增删事件：裁剪新增忽略目标对应结论，并在移除忽略规则时失效对应作用域汇总。
  private func handleIgnoreRulesChanged(
    addedTargets: Set<String>,
    removedTargets: Set<String>,
    scope: IgnoreScope?
  ) {
    if !addedTargets.isEmpty {
      pruneIgnoredTargets(addedTargets)
    }
    if !removedTargets.isEmpty {
      invalidateDomains(Self.domains(for: scope))
    }
    invalidateDomain(.smartCareSummary)
  }

  /// 处理外置卷安全弹出事件：裁剪挂载路径下全部失效文件结论并在无挂载路径时兜底失效空间透镜。
  private func handleVolumeEjected(mountPaths: Set<String>) {
    let normalizedMounts = WorkspacePathMatcher.normalizeSet(mountPaths)
    if normalizedMounts.isEmpty {
      invalidateDomains([.spaceLens, .smartCareSummary])
      return
    }
    pruneMatchingVerdicts(
      in: Self.fileBackedDomains,
      itemIDs: [],
      normalizedPaths: normalizedMounts
    )
    invalidateDomain(.smartCareSummary)
  }

  /// 失效远端云盘与默认云盘域缓存结论，同时保留同一业务域下的邮件清理子作用域结论。
  private func invalidateRemoteCloudScopes() {
    let base = AIReviewDomain.cloudAndEmail.rawValue
    let candidateScopes = allTrackedScopes(for: .cloudAndEmail)
    for scope in candidateScopes {
      let sub = Self.subScope(fromResolvedScope: scope)?.lowercased() ?? ""
      if !sub.contains("mail") {
        invalidateScope(scope)
      }
    }
    if !candidateScopes.contains(base) {
      invalidationGenerationByScope[base, default: 0] &+= 1
    }
  }

  /// 在本地 iCloud 驱逐后清理非邮件、非远端云盘子作用域中缺乏路径映射的条目及批次摘要。
  private func invalidateNonMailCloudScopesIfPathless() {
    let scopes = allTrackedScopes(for: .cloudAndEmail).filter { scope in
      let sub = Self.subScope(fromResolvedScope: scope)?.lowercased() ?? ""
      return !sub.contains("mail") && !sub.contains("remote")
    }
    for scope in scopes {
      let prefix = "\(scope)::"
      let keysToRemove = verdictsByKey.keys.filter {
        $0.hasPrefix(prefix) && verdictPathsByKey[$0] == nil
      }
      for key in keysToRemove {
        verdictsByKey.removeValue(forKey: key)
      }
      clearSummaryAndError(forResolvedScope: scope)
    }
  }

  /// 在指定业务域集合内按条目 ID 或规范路径精确裁剪失效结论并清理受影响作用域摘要与错误。
  private func pruneMatchingVerdicts(
    in domains: Set<AIReviewDomain>,
    itemIDs: Set<String>,
    normalizedPaths: Set<String>
  ) {
    guard !itemIDs.isEmpty || !normalizedPaths.isEmpty else { return }
    var keysToRemove: [String] = []
    var affectedScopes = Set<String>()
    for (key, verdict) in verdictsByKey {
      guard let scope = Self.resolvedScope(fromVerdictKey: key),
        let domain = Self.domain(fromResolvedScope: scope),
        domains.contains(domain)
      else {
        continue
      }
      let recordedPath = verdictPathsByKey[key]
      let matchedID = itemIDs.contains(verdict.itemID)
      let matchedPath = Self.matchesAnyPath(
        recordedPath: recordedPath,
        itemID: verdict.itemID,
        removedPaths: normalizedPaths,
        includeAncestors: domain == .spaceLens
      )
      if matchedID || matchedPath {
        keysToRemove.append(key)
        affectedScopes.insert(scope)
      }
    }
    for key in keysToRemove {
      verdictsByKey.removeValue(forKey: key)
      verdictPathsByKey.removeValue(forKey: key)
    }
    for scope in affectedScopes {
      clearSummaryAndError(forResolvedScope: scope)
    }
  }

  /// 清理来源业务域中未记录磁盘路径的模糊结论以及受影响作用域的旧批次摘要与错误。
  private func prunePathlessVerdictsAndClearSummaries(in domains: [AIReviewDomain]) {
    for domain in domains {
      for scope in allTrackedScopes(for: domain) {
        let prefix = "\(scope)::"
        let pathlessKeys = verdictsByKey.keys.filter {
          $0.hasPrefix(prefix) && verdictPathsByKey[$0] == nil
        }
        for key in pathlessKeys {
          verdictsByKey.removeValue(forKey: key)
        }
        clearSummaryAndError(forResolvedScope: scope)
      }
    }
  }

  /// 跨所有业务域裁剪命中新增忽略目标集合的复核结论并清理对应作用域摘要与错误。
  private func pruneIgnoredTargets(_ addedTargets: Set<String>) {
    var keysToRemove: [String] = []
    var affectedScopes = Set<String>()
    for (key, verdict) in verdictsByKey {
      guard let scope = Self.resolvedScope(fromVerdictKey: key) else { continue }
      let path = verdictPathsByKey[key] ?? verdict.itemID
      if WorkspacePathMatcher.matchesIgnored(
        path: path,
        itemID: verdict.itemID,
        resourceID: verdict.itemID,
        targets: addedTargets
      ) {
        keysToRemove.append(key)
        affectedScopes.insert(scope)
      }
    }
    for key in keysToRemove {
      verdictsByKey.removeValue(forKey: key)
      verdictPathsByKey.removeValue(forKey: key)
    }
    for scope in affectedScopes {
      clearSummaryAndError(forResolvedScope: scope)
    }
  }

  /// 批量失效给定业务域集合的全部复核缓存与摘要。
  private func invalidateDomains(_ domains: [AIReviewDomain]) {
    for domain in domains {
      invalidateDomain(domain)
    }
  }

  /// 清除指定作用域的批次摘要与错误提示并递增该作用域的失效代际号。
  private func clearSummaryAndError(forResolvedScope resolvedScope: String) {
    invalidationGenerationByScope[resolvedScope, default: 0] &+= 1
    scopedBatchSummaries.removeValue(forKey: resolvedScope)
    scopedErrors.removeValue(forKey: resolvedScope)
    if let domain = AIReviewDomain(rawValue: resolvedScope) {
      domainBatchSummaries.removeValue(forKey: domain)
      domainErrors.removeValue(forKey: domain)
    }
  }

  /// 收集指定业务域当前存在缓存结论、摘要、错误或活跃复核的全部规范化作用域键。
  private func allTrackedScopes(for domain: AIReviewDomain) -> Set<String> {
    var scopes: Set<String> = [domain.rawValue]
    for key in verdictsByKey.keys {
      if let scope = Self.resolvedScope(fromVerdictKey: key),
        Self.domain(fromResolvedScope: scope) == domain
      {
        scopes.insert(scope)
      }
    }
    for scope in scopedBatchSummaries.keys where Self.domain(fromResolvedScope: scope) == domain {
      scopes.insert(scope)
    }
    for scope in scopedErrors.keys where Self.domain(fromResolvedScope: scope) == domain {
      scopes.insert(scope)
    }
    return scopes
  }

  /// 判断单条结论记录的路径或 ID 是否命中已移除路径集合（空间透镜同时检查父目录祖先关系）。
  private static func matchesAnyPath(
    recordedPath: String?,
    itemID: String,
    removedPaths: Set<String>,
    includeAncestors: Bool
  ) -> Bool {
    guard !removedPaths.isEmpty else { return false }
    let candidate = recordedPath ?? WorkspacePathMatcher.normalize(itemID)
    guard !candidate.isEmpty else { return false }
    if WorkspacePathMatcher.matches(candidate, against: removedPaths) {
      return true
    }
    if includeAncestors {
      return removedPaths.contains { removed in
        candidate != "/" && removed.hasPrefix(candidate + "/")
      }
    }
    return false
  }

  /// 将文件删除事件来源模块映射为主要归属的 AI 复核业务域列表。
  private static func primaryDomains(for source: WorkspaceMutationSource) -> [AIReviewDomain] {
    switch source {
    case .deepCleanup:
      return [.deepCleanup]
    case .clutter:
      return [.clutterFiles, .clutterSimilarImages]
    case .spaceLens:
      return [.spaceLens]
    case .software:
      return [.softwareLeftovers, .softwareSecurity]
    case .daemon:
      return [.softwareLeftovers]
    case .malware:
      return [.protectionMalware]
    case .privacy:
      return [.protectionPrivacy]
    case .cloud:
      return [.cloudAndEmail]
    case .smartCare:
      return [.deepCleanup, .clutterFiles, .protectionMalware, .protectionPrivacy]
    case .shredder:
      return [.deepCleanup, .clutterFiles, .spaceLens]
    case .protection, .performance, .menuBar, .settings:
      return []
    }
  }

  /// 将忽略规则作用域映射为移除忽略规则时需要失效的受影响 AI 复核业务域列表。
  private static func domains(for scope: IgnoreScope?) -> [AIReviewDomain] {
    switch scope {
    case .cleanup:
      return [.deepCleanup, .spaceLens, .smartCareSummary]
    case .applications:
      return [.softwareLeftovers, .softwareSecurity, .softwareExtensions, .smartCareSummary]
    case .clutter:
      return [.clutterFiles, .clutterSimilarImages, .smartCareSummary]
    case .protection:
      return [.protectionMalware, .protectionPermissions, .protectionPrivacy, .smartCareSummary]
    case .performance:
      return [.performanceStartupAndProcesses, .smartCareSummary]
    case .global, nil:
      return Array(AIReviewDomain.allCases)
    }
  }
}
