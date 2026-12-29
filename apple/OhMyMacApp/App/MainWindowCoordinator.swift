// 统一管理主工作区窗口查找、多场景 openWindow 捕获与关闭态待执行动作排队，消除对菜单栏伴侣的窗口重建依赖。

import AppKit
import OhMyMacCore
import OhMyMacShell
import SwiftUI

/// 标识向主窗口协调器注册 SwiftUI openWindow 动作的宿主场景来源。
enum MainWindowOpenerSource: String, Hashable, Sendable {
  case main
  case settings
  case menuBar
}

/// 进程级共享主窗口协调器，提供唯一规范的主窗口查找、跨场景窗口重建与挂起动作派发。
@MainActor
final class MainWindowCoordinator {
  private static let openerPriority: [MainWindowOpenerSource] = [  // 多场景 openWindow 动作的优先调用顺序
    .main,
    .settings,
    .menuBar,
  ]

  let mainWindowID: String
  private var activeOpeners: [MainWindowOpenerSource: @MainActor (String) -> Void] = [:]
  private var fallbackOpener: (@MainActor (String) -> Void)?
  private var fallbackTask: Task<Void, Never>?

  /// 使用主工作区窗口组场景标识符初始化主窗口协调器。
  init(mainWindowID: String) {
    self.mainWindowID = mainWindowID
  }

  /// 仅查找当前处于可见或最小化状态的主工作区窗口，避免命中已关闭的隐藏残留 NSWindow。
  static func findVisibleOrMinimizedMainWindow(mainWindowID: String) -> NSWindow? {
    NSApp.windows.first { window in
      guard window.canBecomeMain, !(window is NSPanel) else { return false }
      guard window.isVisible || window.isMiniaturized else { return false }
      let rawID = window.identifier?.rawValue ?? ""
      return rawID.contains(mainWindowID)
    }
  }

  /// 查找当前协调器所管理的主工作区可见或最小化窗口。
  func findVisibleOrMinimizedMainWindow() -> NSWindow? {
    Self.findVisibleOrMinimizedMainWindow(mainWindowID: mainWindowID)
  }

  /// 注册来自主窗口、设置窗口或菜单栏场景的实时 openWindow 动作闭包。
  func registerOpener(
    source: MainWindowOpenerSource,
    openWindow: @escaping @MainActor (String) -> Void
  ) {
    activeOpeners[source] = openWindow
    fallbackOpener = openWindow
  }

  /// 注销指定宿主场景的活跃 openWindow 动作闭包并保留兜底引用。
  func unregisterOpener(source: MainWindowOpenerSource) {
    activeOpeners.removeValue(forKey: source)
  }

  /// 激活应用并前置已有主工作区窗口；若全部主窗口已关闭则直接通过实时 openWindow 或兜底机制重建。
  @discardableResult
  func activateOrRequestMainWindow() -> Bool {
    NSApp.activate(ignoringOtherApps: true)
    if let existing = findVisibleOrMinimizedMainWindow() {
      fallbackTask?.cancel()
      fallbackTask = nil
      if existing.isMiniaturized {
        existing.deminiaturize(nil)
      }
      existing.makeKeyAndOrderFront(nil)
      return true
    }
    requestNewMainWindow()
    return false
  }

  /// 唤起或重建主窗口并弹出应用更新详情面板，窗口关闭时先排队挂起动作防丢事件。
  func openUpdateSheet(updateManager: AppUpdateManager?) {
    if findVisibleOrMinimizedMainWindow() != nil {
      _ = activateOrRequestMainWindow()
      NotificationCenter.default.post(
        name: RootSplitView.openUpdateSheetNotification,
        object: nil
      )
    } else {
      updateManager?.enqueuePendingSheetAction(.openSheet)
      _ = activateOrRequestMainWindow()
    }
  }

  /// 唤起或重建主窗口并触发就绪更新安装重启，窗口关闭时先排队挂起动作防丢事件。
  func installReadyUpdate(updateManager: AppUpdateManager?) {
    if findVisibleOrMinimizedMainWindow() != nil {
      _ = activateOrRequestMainWindow()
      NotificationCenter.default.post(
        name: RootSplitView.installReadyUpdateNotification,
        object: nil
      )
    } else {
      updateManager?.enqueuePendingSheetAction(.installAndRestart)
      _ = activateOrRequestMainWindow()
    }
  }

  /// 唤起或重建主窗口并执行手动检查更新，窗口关闭时先登记待执行检查请求再重建窗口。
  func checkForUpdates(
    updateManager: AppUpdateManager,
    pendingActions: PendingMainWindowActions
  ) {
    if findVisibleOrMinimizedMainWindow() != nil {
      _ = activateOrRequestMainWindow()
      NotificationCenter.default.post(
        name: RootSplitView.checkForUpdatesNotification,
        object: nil
      )
    } else {
      updateManager.enqueuePendingSheetAction(.openSheet)
      pendingActions.markPendingCheckForUpdates()
      _ = activateOrRequestMainWindow()
    }
  }

  /// 唤起或重建主窗口并弹出屏幕清洁模式启动面板，窗口关闭时先登记挂起标记再重建窗口。
  func openScreenCleaning(preferences: MenuBarPreferences) {
    if findVisibleOrMinimizedMainWindow() != nil {
      _ = activateOrRequestMainWindow()
      NotificationCenter.default.post(
        name: RootSplitView.openScreenCleaningNotification,
        object: nil
      )
    } else {
      preferences.markPendingScreenCleaningSheet()
      _ = activateOrRequestMainWindow()
    }
  }

  /// 唤起或重建主窗口并弹出 AI 提供商快捷配置弹窗，窗口关闭时先登记挂起标记再重建窗口。
  func openAIQuickSetup(pendingActions: PendingMainWindowActions) {
    if findVisibleOrMinimizedMainWindow() != nil {
      _ = activateOrRequestMainWindow()
      NotificationCenter.default.post(
        name: RootSplitView.openAIQuickSetupNotification,
        object: nil
      )
    } else {
      pendingActions.markPendingAIQuickSetup()
      _ = activateOrRequestMainWindow()
    }
  }

  /// 按场景优先级挑选实时 openWindow 闭包重建主窗口，并在兜底场景派发内部通知与 AppKit 新窗口动作。
  private func requestNewMainWindow() {
    if let opener = resolveOpener() {
      opener(mainWindowID)
      scheduleFallbackIfStillClosed()
      return
    }
    dispatchFallbackWindowCreation()
  }

  /// 按主窗口、设置窗口、菜单栏与历史兜底顺序选取可用的 openWindow 动作。
  private func resolveOpener() -> (@MainActor (String) -> Void)? {
    for source in Self.openerPriority {
      if let opener = activeOpeners[source] {
        return opener
      }
    }
    return fallbackOpener
  }

  /// 在短暂延迟后复核主窗口是否已成功出现，若仍未打开则执行通知与 AppKit 新窗口兜底。
  private func scheduleFallbackIfStillClosed() {
    fallbackTask?.cancel()
    fallbackTask = Task { @MainActor [weak self] in
      try? await Task.sleep(for: .milliseconds(80))
      guard !Task.isCancelled, let self else { return }
      self.fallbackTask = nil
      if self.findVisibleOrMinimizedMainWindow() == nil {
        self.dispatchFallbackWindowCreation()
      }
    }
  }

  /// 通过内部重开通知与 AppKit newWindowForTab 动作兜底请求创建主工作区窗口。
  private func dispatchFallbackWindowCreation() {
    NotificationCenter.default.post(
      name: OhMyMacApp.openMainWindowNotification,
      object: nil
    )
    if findVisibleOrMinimizedMainWindow() == nil {
      _ = NSApp.sendAction(#selector(NSResponder.newWindowForTab(_:)), to: nil, from: nil)
    }
  }
}

/// 将宿主视图环境中的 openWindow 动作自动注册至共享主窗口协调器的修饰器。
private struct MainWindowOpenerRegistrar: ViewModifier {
  @Environment(\.openWindow) private var openWindow
  let coordinator: MainWindowCoordinator
  let source: MainWindowOpenerSource
  let unregisterOnDisappear: Bool

  /// 在视图挂载时捕获实时 openWindow 动作并按配置在卸载时注销活跃标记。
  func body(content: Content) -> some View {
    content
      .onAppear {
        coordinator.registerOpener(source: source) { id in
          openWindow(id: id)
        }
      }
      .onDisappear {
        if unregisterOnDisappear {
          coordinator.unregisterOpener(source: source)
        }
      }
  }
}

extension View {
  /// 向共享主窗口协调器注册当前场景的 openWindow 能力以支持停用菜单栏伴侣时重建主窗口。
  func registerMainWindowOpener(
    coordinator: MainWindowCoordinator,
    source: MainWindowOpenerSource,
    unregisterOnDisappear: Bool = true
  ) -> some View {
    modifier(
      MainWindowOpenerRegistrar(
        coordinator: coordinator,
        source: source,
        unregisterOnDisappear: unregisterOnDisappear
      )
    )
  }
}
