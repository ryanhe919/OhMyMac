// 为安全与隐私工作区提供跨模块变更订阅、懒刷新 TCC 权限与外部已删除条目原地剪枝扩展。

import Foundation
import OhMyMacCore

extension ProtectionStore {
  /// 订阅跨模块状态变更总线，在软件变更、外部 TCC 撤销或移除应用包后标记或即时刷新权限审计。
  func subscribeToWorkspaceMutations() {
    mutationBus.subscribe(owner: self) { [weak self] event in
      guard let self else { return }
      switch event {
      case .softwareChanged:
        if self.report != nil {
          self.needsTccRefresh = true
        }
      case .tccPermissionsChanged(let source, _):
        guard source != .protection else { return }
        if self.report != nil {
          self.needsTccRefresh = true
        }
      case .filesRemoved(_, _, let paths, _):
        guard self.report != nil, Self.containsAppBundlePath(paths) else { return }
        self.needsTccRefresh = true
        if self.workspaceMode == .permissions, !self.isScanning, !self.isRevoking {
          Task { @MainActor [weak self] in
            await self?.refreshTccIfStale()
          }
        }
      default:
        break
      }
    }
  }

  /// 判断已移除路径集合中是否包含以 `.app` 结尾的应用程序包路径（大小写不敏感）。
  private static func containsAppBundlePath(_ paths: Set<String>) -> Bool {
    paths.contains { raw in
      let normalized = WorkspacePathMatcher.normalize(raw)
      let candidate = normalized.isEmpty ? raw : normalized
      return candidate.lowercased().hasSuffix(".app")
    }
  }

  /// 当用户切换回安全与隐私工作区且先前标记为过期时执行按需 TCC 权限懒刷新。
  public func refreshTccIfStale() async {
    guard needsTccRefresh, !isScanning, !isRevoking else { return }
    needsTccRefresh = false
    await refresh()
  }
}
