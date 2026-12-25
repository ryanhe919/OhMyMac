// 承接 MenuBarExtra(.window) 的真实 NSWindow 开关生命周期监听与基于 View 环境的可靠主窗口恢复桥接。

import AppKit
import FeatureMenuBar
import OhMyMacCore
import OhMyMacShell
import SwiftUI

/// 托管于 MenuBarExtra 内部的 SwiftUI 视图包装器，确保 openWindow 环境动作与面板显隐监听真实生效。
struct MenuBarPopoverHostView: View {
  @Environment(\.openWindow) private var openWindow

  let store: MenuBarStore
  let preferences: MenuBarPreferences
  let mainWindowID: String

  var body: some View {
    MenuBarPopoverView(
      store: store,
      onOpenMainWindow: { target in
        openMainWorkspace(target: target)
      },
      onOpenScreenCleaning: {
        openScreenCleaningFromMenuBar()
      },
      onQuitApp: {
        NSApp.terminate(nil)
      }
    )
    .background(
      MenuBarWindowLifecycleObserver(
        onOpen: { store.handlePopoverOpen() },
        onClose: { store.handlePopoverClose() }
      )
    )
    .onReceive(NotificationCenter.default.publisher(for: OhMyMacApp.openMainWindowNotification)) {
      _ in
      openMainWorkspace(target: nil)
    }
  }

  /// 唤醒可见或已最小化的主窗口（全部关闭时调用 openWindow 新建），并投递强类型分区路由。
  private func openMainWorkspace(target: AppNavigationTarget?) {
    if let target {
      preferences.postNavigationRequest(target: target)
    }
    NSApp.activate(ignoringOtherApps: true)
    if let existing = findVisibleOrMinimizedMainWindow() {
      if existing.isMiniaturized {
        existing.deminiaturize(nil)
      }
      existing.makeKeyAndOrderFront(nil)
    } else {
      openWindow(id: mainWindowID)
    }
  }

  /// 从菜单栏快捷动作唤醒或重建主窗口并立即弹出屏幕清洁模式启动面板。
  private func openScreenCleaningFromMenuBar() {
    NSApp.activate(ignoringOtherApps: true)
    if let existing = findVisibleOrMinimizedMainWindow() {
      if existing.isMiniaturized {
        existing.deminiaturize(nil)
      }
      existing.makeKeyAndOrderFront(nil)
      NotificationCenter.default.post(
        name: RootSplitView.openScreenCleaningNotification,
        object: nil
      )
    } else {
      preferences.markPendingScreenCleaningSheet()
      openWindow(id: mainWindowID)
    }
  }

  /// 仅查找当前处于可见或最小化状态的主工作区窗口，避免命中已关闭的隐藏残留 NSWindow。
  private func findVisibleOrMinimizedMainWindow() -> NSWindow? {
    NSApp.windows.first { window in
      guard window.canBecomeMain, !(window is NSPanel) else { return false }
      guard window.isVisible || window.isMiniaturized else { return false }
      let rawID = window.identifier?.rawValue ?? ""
      return rawID.contains(mainWindowID)
    }
  }
}

/// 以线程安全方式托管并自动注销 NotificationCenter 观察者令牌，满足 Swift 6 非隔离 deinit 约束。
private final class WindowObserverBag: @unchecked Sendable {
  private let lock = NSLock()
  private var tokens: [NSObjectProtocol] = []

  /// 初始化空的窗口通知观察者容器。
  init() {}

  deinit {
    removeAll()
  }

  /// 替换当前持有的全部通知观察者令牌并立即注销旧令牌。
  func replace(with newTokens: [NSObjectProtocol]) {
    let oldTokens = lock.withLock { () -> [NSObjectProtocol] in
      let previous = tokens
      tokens = newTokens
      return previous
    }
    for token in oldTokens {
      NotificationCenter.default.removeObserver(token)
    }
  }

  /// 注销并清空当前持有的全部通知观察者令牌。
  func removeAll() {
    replace(with: [])
  }
}

/// 监听 MenuBarExtra(.window) 底层宿主 NSWindow 焦点与关闭通知的桥接视图，彻底解决 .onDisappear 不触发的问题。
private struct MenuBarWindowLifecycleObserver: NSViewRepresentable {
  let onOpen: @MainActor () -> Void
  let onClose: @MainActor () -> Void

  /// 追踪宿主菜单栏弹窗 NSWindow 的 didBecomeKey、didResignKey 与 willClose 生命周期事件。
  @MainActor
  final class AnchorView: NSView {
    var onOpen: (() -> Void)?
    var onClose: (() -> Void)?
    private let observerBag = WindowObserverBag()
    private weak var observedWindow: NSWindow?
    private var isPopoverActive = false

    /// 视图挂载或脱离菜单栏弹窗 NSWindow 时重新绑定或清理窗口通知监听。
    override func viewDidMoveToWindow() {
      super.viewDidMoveToWindow()
      guard observedWindow !== window else { return }
      teardownObservers()
      guard let window else {
        notifyClosedIfNeeded()
        return
      }
      observedWindow = window
      attachObservers(to: window)
      if window.isVisible && window.isKeyWindow {
        notifyOpenedIfNeeded()
      }
    }

    /// 为宿主 NSWindow 注册 key 焦点获取、失去焦点与窗口关闭监听。
    private func attachObservers(to window: NSWindow) {
      let center = NotificationCenter.default
      let becomeKey = center.addObserver(
        forName: NSWindow.didBecomeKeyNotification,
        object: window,
        queue: .main
      ) { [weak self] _ in
        MainActor.assumeIsolated {
          self?.notifyOpenedIfNeeded()
        }
      }
      let resignKey = center.addObserver(
        forName: NSWindow.didResignKeyNotification,
        object: window,
        queue: .main
      ) { [weak self] _ in
        MainActor.assumeIsolated {
          self?.notifyClosedIfNeeded()
        }
      }
      let willClose = center.addObserver(
        forName: NSWindow.willCloseNotification,
        object: window,
        queue: .main
      ) { [weak self] _ in
        MainActor.assumeIsolated {
          self?.notifyClosedIfNeeded()
        }
      }
      observerBag.replace(with: [becomeKey, resignKey, willClose])
    }

    /// 移除此前注册的全部窗口生命周期监听令牌。
    private func teardownObservers() {
      observerBag.removeAll()
      observedWindow = nil
    }

    /// 去重触发菜单栏面板展开回调。
    private func notifyOpenedIfNeeded() {
      guard !isPopoverActive else { return }
      isPopoverActive = true
      onOpen?()
    }

    /// 去重触发菜单栏面板收起回调以恢复 15 秒低功耗后台采样。
    private func notifyClosedIfNeeded() {
      guard isPopoverActive else { return }
      isPopoverActive = false
      onClose?()
    }
  }

  /// 创建菜单栏窗口生命周期锚点视图并绑定开关回调。
  func makeNSView(context: Context) -> AnchorView {
    let view = AnchorView()
    view.onOpen = onOpen
    view.onClose = onClose
    return view
  }

  /// 更新锚点视图持有的最新面板开关回调。
  func updateNSView(_ nsView: AnchorView, context: Context) {
    nsView.onOpen = onOpen
    nsView.onClose = onClose
  }
}
