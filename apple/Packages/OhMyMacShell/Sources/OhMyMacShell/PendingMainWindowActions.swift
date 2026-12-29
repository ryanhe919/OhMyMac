// 管理主窗口关闭期间排队的更新检查与 AI 快捷配置待执行动作，避免窗口重建时事件丢失。

import Foundation

/// 在主工作区窗口尚未打开时暂存跨场景待执行动作并在主窗口挂载后一次性消费的协调队列。
@MainActor
public final class PendingMainWindowActions {
  public static let shared = PendingMainWindowActions()  // 应用进程级共享的主窗口待执行动作队列

  private var pendingCheckForUpdates = false
  private var pendingAIQuickSetup = false

  /// 创建独立的主窗口待执行动作队列实例以支持单元测试隔离。
  public init() {}

  /// 登记在主窗口可见后立即弹出更新面板并触发手动检查更新的挂起请求。
  public func markPendingCheckForUpdates() {
    pendingCheckForUpdates = true
  }

  /// 消费并返回是否存在尚未执行的手动检查更新挂起请求。
  public func consumePendingCheckForUpdates() -> Bool {
    let pending = pendingCheckForUpdates
    pendingCheckForUpdates = false
    return pending
  }

  /// 登记在主窗口可见后立即弹出 AI 提供商快捷配置弹窗的挂起请求。
  public func markPendingAIQuickSetup() {
    pendingAIQuickSetup = true
  }

  /// 消费并返回是否存在尚未执行的 AI 快捷配置挂起请求。
  public func consumePendingAIQuickSetup() -> Bool {
    let pending = pendingAIQuickSetup
    pendingAIQuickSetup = false
    return pending
  }
}
