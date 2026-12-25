// 管理 macOS 应用生命周期代理，在启用菜单栏伴侣后台常驻时拦截关闭最后一个主窗口触发的进程退出。

import AppKit

/// 协调关闭最后一个主窗口时是否保留常驻菜单栏伴侣运行的应用代理类。
@MainActor
final class OhMyMacAppDelegate: NSObject, NSApplicationDelegate {
  var shouldKeepRunningInBackground: () -> Bool = { true }

  /// 根据当前菜单栏后台常驻偏好决定关闭最后一个窗口后是否退出应用（Cmd+Q 始终允许正常退出）。
  func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    !shouldKeepRunningInBackground()
  }
}
