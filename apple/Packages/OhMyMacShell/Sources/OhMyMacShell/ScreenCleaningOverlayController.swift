// 管理全部已连接显示器上的无边框全屏防反光 NSWindow 蒙层、光标平衡隐藏与主线程安全销毁。

import AppKit
import CoreGraphics
import Foundation
import OhMyMacCore
import SwiftUI

/// 保存活跃蒙层窗口集合与光标隐藏计数并保证窗口始终在主线程安全关闭与释放。
final class OverlayTeardownState: @unchecked Sendable {
  /// 受锁保护的多显示器蒙层窗口与光标隐藏深度记录。
  private struct Snapshot {
    var windowsByDisplayID: [UInt32: NSWindow] = [:]
    var cursorHideDepth: Int = 0
  }

  private let lock = NSLock()
  private var snapshot = Snapshot()

  /// 初始化蒙层窗口生命周期清理容器。
  init() {}

  /// 读取当前已挂载的蒙层窗口映射副本。
  func currentWindows() -> [UInt32: NSWindow] {
    lock.withLock { snapshot.windowsByDisplayID }
  }

  /// 更新已挂载的蒙层窗口映射表。
  func setWindows(_ windows: [UInt32: NSWindow]) {
    lock.withLock {
      snapshot.windowsByDisplayID = windows
    }
  }

  /// 在光标尚未隐藏时将隐藏计数置为 1 并返回是否需要调用隐藏接口。
  func markCursorHiddenIfNeeded() -> Bool {
    lock.withLock {
      guard snapshot.cursorHideDepth == 0 else { return false }
      snapshot.cursorHideDepth = 1
      return true
    }
  }

  /// 提取当前全部窗口与待平衡恢复的光标隐藏计数并清空内部状态记录。
  func drainAll() -> (windows: [NSWindow], cursorUnhideCount: Int) {
    lock.withLock {
      let current = snapshot
      snapshot = Snapshot()
      return (Array(current.windowsByDisplayID.values), current.cursorHideDepth)
    }
  }

  /// 确保在主线程提取并关闭全部蒙层窗口同时平衡恢复鼠标指针可见性。
  func teardownAll() {
    if !Thread.isMainThread {
      DispatchQueue.main.async { [self] in
        self.teardownAll()
      }
      return
    }
    MainActor.assumeIsolated {
      let drained = drainAll()
      for window in drained.windows {
        window.orderOut(nil)
        window.close()
      }
      for _ in 0..<drained.cursorUnhideCount {
        NSCursor.unhide()
      }
    }
  }
}

/// 负责在每块已连接显示器上铺设并动态同步防反光全屏蒙层窗口的 AppKit 控制器。
@MainActor
public final class ScreenCleaningOverlayController: ScreenCleaningOverlayPresenting {
  private static let screenNumberKey = NSDeviceDescriptionKey("NSScreenNumber")  // 显示器编号键
  private static let matteBackgroundColor = NSColor(  // 防反光全屏窗口底层哑光黑背景色
    srgbRed: 0.027,
    green: 0.035,
    blue: 0.051,
    alpha: 1.0
  )

  private let teardownState = OverlayTeardownState()
  private var overlayModel: ScreenCleaningOverlayModel?
  private var isShowing = false

  /// 初始化多显示器防反光全屏蒙层控制器。
  public init() {}

  deinit {
    teardownState.teardownAll()
  }

  public var activeWindowCount: Int {
    teardownState.currentWindows().count
  }

  /// 为全部已连接显示器创建防反光全屏蒙层并平衡隐藏鼠标指针。
  public func showOverlays(
    for displays: [ScreenCleaningDisplayDescriptor],
    snapshot: ScreenCleaningSessionSnapshot
  ) {
    isShowing = true
    let model = ensureOverlayModel(snapshot: snapshot)
    model.snapshot = snapshot
    reconcileWindows(model: model)
    if teardownState.markCursorHiddenIfNeeded() {
      NSCursor.hide()
    }
  }

  /// 更新共享蒙层模型以平滑刷新全部显示器上的倒计时与长按解锁进度环。
  public func updateOverlays(snapshot: ScreenCleaningSessionSnapshot) {
    overlayModel?.snapshot = snapshot
  }

  /// 响应协调器推送的显示器热插拔变更并动态增删或调整每块屏幕上的防反光全屏蒙层窗口。
  public func reconcileOverlays(
    for displays: [ScreenCleaningDisplayDescriptor],
    snapshot: ScreenCleaningSessionSnapshot
  ) {
    guard isShowing else { return }
    let model = ensureOverlayModel(snapshot: snapshot)
    model.snapshot = snapshot
    reconcileWindows(model: model)
  }

  /// 幂等地隐藏并销毁全部防反光全屏蒙层窗口并平衡恢复鼠标指针显示。
  public func hideOverlays() {
    isShowing = false
    overlayModel = nil
    teardownState.teardownAll()
  }

  /// 获取或按指定快照初始化共享蒙层数据模型。
  private func ensureOverlayModel(
    snapshot: ScreenCleaningSessionSnapshot
  ) -> ScreenCleaningOverlayModel {
    if let existing = overlayModel {
      return existing
    }
    let created = ScreenCleaningOverlayModel(snapshot: snapshot)
    overlayModel = created
    return created
  }

  /// 比对当前已连接 NSScreen 列表并同步新增、更新与移除对应全屏蒙层窗口。
  private func reconcileWindows(model: ScreenCleaningOverlayModel) {
    var windows = teardownState.currentWindows()
    var activeIDs = Set<UInt32>()

    for (index, screen) in NSScreen.screens.enumerated() {
      let displayID = Self.displayID(for: screen, fallbackIndex: index)
      activeIDs.insert(displayID)
      if let existing = windows[displayID] {
        if existing.frame != screen.frame {
          existing.setFrame(screen.frame, display: true)
        }
        existing.orderFrontRegardless()
      } else {
        let created = makeOverlayWindow(for: screen, model: model)
        created.orderFrontRegardless()
        windows[displayID] = created
      }
    }

    for (displayID, window) in windows where !activeIDs.contains(displayID) {
      window.orderOut(nil)
      window.close()
      windows.removeValue(forKey: displayID)
    }

    teardownState.setWindows(windows)
  }

  /// 为单块显示器构造覆盖全空间与全屏辅助层的无边框防反光蒙层窗口。
  private func makeOverlayWindow(
    for screen: NSScreen,
    model: ScreenCleaningOverlayModel
  ) -> NSWindow {
    let window = NSWindow(
      contentRect: screen.frame,
      styleMask: [.borderless],
      backing: .buffered,
      defer: false
    )
    window.isReleasedWhenClosed = false
    window.level = .screenSaver
    window.collectionBehavior = [
      .canJoinAllSpaces, .fullScreenAuxiliary, .stationary, .ignoresCycle,
    ]
    window.isOpaque = true
    window.hasShadow = false
    window.backgroundColor = Self.matteBackgroundColor
    window.ignoresMouseEvents = false

    let hostingView = NSHostingView(rootView: ScreenCleaningOverlayHostView(model: model))
    hostingView.safeAreaRegions = []
    hostingView.sizingOptions = []
    hostingView.frame = CGRect(origin: .zero, size: screen.frame.size)
    window.contentView = hostingView
    window.setFrame(screen.frame, display: true)
    return window
  }

  /// 提取 NSScreen 对应的稳定物理显示器编号并在缺失时回退索引值。
  private static func displayID(for screen: NSScreen, fallbackIndex: Int) -> UInt32 {
    if let number = screen.deviceDescription[screenNumberKey] as? NSNumber {
      return number.uint32Value
    }
    return UInt32(fallbackIndex + 1)
  }
}
