// 管理 macOS 应用生命周期代理，在启用菜单栏伴侣后台常驻时拦截关闭最后一个主窗口触发的进程退出并启动初始后台监控。

import AppKit
import OhMyMacCore

/// 协调应用启动初始化与关闭最后一个主窗口时是否保留常驻菜单栏伴侣运行的应用代理类。
@MainActor
final class OhMyMacAppDelegate: NSObject, NSApplicationDelegate {
  static var activeKeepRunningPolicy: () -> Bool = {  // 关闭最后一个主窗口前读取的后台常驻判定策略
    let companionOn =
      UserDefaults.standard.object(forKey: MenuBarPreferences.companionEnabledKey) as? Bool ?? true
    let keepRunning =
      UserDefaults.standard.object(forKey: MenuBarPreferences.keepRunningKey) as? Bool ?? true
    return companionOn && keepRunning
  }
  static var onDidFinishLaunching: (() -> Void)?  // 应用启动完成时触发的后台初始化回调
  static var onWillTerminate: (() -> Void)?  // 应用即将退出时触发的实时监控清理回调
  static var notificationDelegate: DaemonNotificationCenterDelegate?  // 保持强引用的系统通知中心交互代理实例

  /// 应用启动完成后触发已绑定的菜单栏监控与后台保活初始化逻辑。
  func applicationDidFinishLaunching(_ notification: Notification) {
    Self.onDidFinishLaunching?()
  }

  /// 应用即将退出时同步停止实时恶意软件与废纸篓后台监听流，防止原生句柄或后台线程泄漏。
  func applicationWillTerminate(_ notification: Notification) {
    Self.onWillTerminate?()
  }

  /// 根据当前菜单栏后台常驻偏好决定关闭最后一个窗口后是否退出应用（Cmd+Q 始终允许正常退出）。
  func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    !Self.activeKeepRunningPolicy()
  }
}
