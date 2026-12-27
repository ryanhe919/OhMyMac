// 为安全与隐私工作区提供跨模块变更订阅、懒刷新 TCC 权限与外部已删除条目原地剪枝扩展。

import Foundation
import OhMyMacCore

extension ProtectionStore {
  /// 订阅跨模块状态变更总线，在软件变更或外部 TCC 撤销后按需标记权限审计待懒刷新。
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
      default:
        break
      }
    }
  }

  /// 当用户切换回安全与隐私工作区且先前标记为过期时执行按需 TCC 权限懒刷新。
  public func refreshTccIfStale() async {
    guard needsTccRefresh, !isScanning, !isRevoking else { return }
    needsTccRefresh = false
    await refresh()
  }
}
