// 提供屏幕清洁模式的原生系统权限探测、单调时钟调度器与 AppKit 多显示器热插拔提供器实现。

import AppKit
import ApplicationServices
import CoreGraphics
import Foundation

/// 封装 GCD 定时源以实现可取消的周期或看门狗调度句柄。
private final class DispatchTimerHandle: ScreenCleaningCancellable, @unchecked Sendable {
  private let lock = NSLock()
  private var timer: (any DispatchSourceTimer)?

  /// 使用已配置的 GCD 定时源初始化可取消句柄。
  init(timer: any DispatchSourceTimer) {
    self.timer = timer
  }

  deinit {
    cancel()
  }

  /// 幂等地取消并释放底层 GCD 定时源。
  func cancel() {
    let activeTimer = lock.withLock { () -> (any DispatchSourceTimer)? in
      let current = timer
      timer = nil
      return current
    }
    activeTimer?.setEventHandler {}
    activeTimer?.cancel()
  }
}

/// 基于系统单调时钟与独立高优先级队列的生产级计时与看门狗调度器。
public struct SystemScreenCleaningScheduler: ScreenCleaningTimerScheduling {
  private static let watchdogQueue = DispatchQueue(  // 独立于主线程的硬兜底看门狗高优先级队列
    label: "dev.ohmymac.screen-cleaning.watchdog",
    qos: .userInteractive
  )

  /// 初始化生产级屏幕清洁定时器调度器。
  public init() {}

  /// 读取当前进程单调递增运行时间秒数。
  public func now() -> TimeInterval {
    ProcessInfo.processInfo.systemUptime
  }

  /// 在主队列按固定周期调度重复回调任务。
  public func scheduleMainRepeating(
    interval: TimeInterval,
    handler: @escaping @MainActor @Sendable () -> Void
  ) -> any ScreenCleaningCancellable {
    let clamped = max(0.01, interval)
    let timer = DispatchSource.makeTimerSource(flags: [], queue: .main)
    timer.schedule(deadline: .now() + clamped, repeating: clamped, leeway: .milliseconds(10))
    timer.setEventHandler {
      MainActor.assumeIsolated {
        handler()
      }
    }
    timer.resume()
    return DispatchTimerHandle(timer: timer)
  }

  /// 在独立后台高优先级队列调度单次硬兜底看门狗任务。
  public func scheduleWatchdog(
    delay: TimeInterval,
    handler: @escaping @Sendable () -> Void
  ) -> any ScreenCleaningCancellable {
    let clamped = max(0.01, delay)
    let timer = DispatchSource.makeTimerSource(flags: [], queue: Self.watchdogQueue)
    timer.schedule(deadline: .now() + clamped, leeway: .milliseconds(25))
    timer.setEventHandler {
      handler()
    }
    timer.resume()
    return DispatchTimerHandle(timer: timer)
  }
}

/// 基于 AppKit NSScreen 枚举连接显示器并监听显示器参数变更的生产级实现。
@MainActor
public final class MacOSScreenCleaningDisplayProvider: ScreenCleaningDisplayProviding {
  private static let screenNumberKey = NSDeviceDescriptionKey("NSScreenNumber")  // 显示器编号键

  /// 初始化原生 macOS 显示器信息提供器。
  public init() {}

  /// 枚举当前全部已连接屏幕并提取显示编号、名称与全局边界区域。
  public func currentDisplays() -> [ScreenCleaningDisplayDescriptor] {
    NSScreen.screens.enumerated().map { index, screen in
      let rawID = (screen.deviceDescription[Self.screenNumberKey] as? NSNumber)?.uint32Value
      let displayID = rawID ?? UInt32(index + 1)
      return ScreenCleaningDisplayDescriptor(
        id: displayID,
        name: screen.localizedName,
        frame: screen.frame
      )
    }
  }

  /// 订阅显示器参数热插拔通知并在主线程触发外部回调。
  public func observeDisplayChanges(_ handler: @escaping @MainActor () -> Void) -> AnyObject {
    NotificationCenter.default.addObserver(
      forName: NSApplication.didChangeScreenParametersNotification,
      object: nil,
      queue: .main
    ) { _ in
      MainActor.assumeIsolated {
        handler()
      }
    }
  }

  /// 注销已注册的显示器参数热插拔观察者令牌。
  public func stopObserving(_ token: AnyObject) {
    NotificationCenter.default.removeObserver(token)
  }
}

/// 面向真实 macOS 系统的辅助功能与输入监控权限检查及设置跳转实现。
public struct MacOSScreenCleaningPermissionProvider: ScreenCleaningPermissionChecking {
  private static let accessibilityPromptOptionKey = "AXTrustedCheckOptionPrompt"  // 触发辅助功能弹窗的选项键名

  /// 初始化原生 macOS 屏幕清洁权限探测实现。
  public init() {}

  /// 无弹窗检查当前进程的辅助功能与输入监控授权状态。
  public func currentStatus() -> ScreenCleaningPermissionStatus {
    ScreenCleaningPermissionStatus(
      accessibilityGranted: AXIsProcessTrusted(),
      inputMonitoringGranted: CGPreflightListenEventAccess()
    )
  }

  /// 触发系统辅助功能授权引导对话框。
  public func requestAccessibilityPermission() {
    let options = [Self.accessibilityPromptOptionKey: true] as CFDictionary
    _ = AXIsProcessTrustedWithOptions(options)
  }

  /// 请求系统输入监控权限并返回当前授权结果。
  @discardableResult
  public func requestInputMonitoringPermission() -> Bool {
    CGRequestListenEventAccess()
  }

  /// 打开系统设置的辅助功能隐私权限界面。
  @MainActor
  public func openAccessibilitySettings() {
    if let primary = ScreenCleaningPermissionStatus.accessibilitySettingsURL,
      NSWorkspace.shared.open(primary)
    {
      return
    }
    if let fallback = ScreenCleaningPermissionStatus.accessibilityLegacySettingsURL {
      NSWorkspace.shared.open(fallback)
    }
  }

  /// 打开系统设置的输入监控隐私权限界面。
  @MainActor
  public func openInputMonitoringSettings() {
    if let primary = ScreenCleaningPermissionStatus.inputMonitoringSettingsURL,
      NSWorkspace.shared.open(primary)
    {
      return
    }
    if let fallback = ScreenCleaningPermissionStatus.inputMonitoringLegacySettingsURL {
      NSWorkspace.shared.open(fallback)
    }
  }
}
