// 为性能优化工作区提供跨模块状态变更订阅、启动项懒刷新与外部删除 plist 原地剪枝扩展。

import Foundation
import OhMyMacCore

extension PerformanceStore {
  /// 订阅全局跨模块状态变更总线，原地移除外部已删启动项并同步刷新浏览器管家状态。
  func subscribeToWorkspaceMutations() {
    mutationBus.subscribe(owner: self) { [weak self] event in
      guard let self else { return }
      switch event {
      case .filesRemoved(let source, _, let paths, _):
        guard source != .performance, !paths.isEmpty else { return }
        self.pruneStartupItemsMatchingRemovedPaths(paths)
      case .launchItemsChanged(let source, _):
        guard source != .performance else { return }
        if self.hasLoadedStartupItems {
          self.needsStartupRefresh = true
        }
      case .softwareChanged:
        if self.hasLoadedStartupItems {
          self.needsStartupRefresh = true
        }
      case .maintenanceCompleted(let source):
        guard source != .performance else { return }
        if self.hasLoadedOverview {
          if !self.isLoadingOverview && !self.isRunning {
            Task { @MainActor [weak self] in
              await self?.refreshOverview()
            }
          } else {
            self.needsOverviewRefresh = true
          }
        }
      case .browserCareChanged(let source):
        guard source != .performance else { return }
        if self.hasLoadedBrowserCare && !self.isLoadingBrowserCare
          && !self.isRunningBrowserCareAction
        {
          Task { @MainActor [weak self] in
            await self?.refreshBrowserCare()
          }
        }
      default:
        break
      }
    }
  }

  /// 当用户切换回性能维护页且总览被标记为过期时执行按需懒刷新。
  public func refreshOverviewIfStale() async {
    guard needsOverviewRefresh, !isLoadingOverview, !isRunning else { return }
    needsOverviewRefresh = false
    await refreshOverview()
  }

  /// 当用户切换回性能优化页面且启动项被标记为过期时执行按需懒刷新。
  public func refreshStartupIfStale() async {
    guard needsStartupRefresh, !isLoadingStartupItems else { return }
    needsStartupRefresh = false
    await refreshStartupItems()
  }

  /// 按规范路径匹配规则从启动项清单中原地移除已被其他模块删除的 plist 条目。
  private func pruneStartupItemsMatchingRemovedPaths(_ paths: Set<String>) {
    let allItems = startupInventory.loginItems + startupInventory.backgroundItems
    guard hasLoadedStartupItems, !allItems.isEmpty else { return }
    let normalized = WorkspacePathMatcher.normalizeSet(paths)
    guard !normalized.isEmpty else { return }
    let matchedIDs = allItems.compactMap { item -> String? in
      guard let plistPath = item.plistPath else { return nil }
      return WorkspacePathMatcher.matches(plistPath, against: normalized) ? item.id : nil
    }
    for id in matchedIDs {
      removeLocalStartupItem(itemID: id)
    }
  }
}
