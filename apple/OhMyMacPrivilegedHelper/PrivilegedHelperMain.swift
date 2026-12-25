// OhMyMac SMAppService 特权 XPC LaunchDaemon 最小入口点，启动经代码签名强鉴权的 XPC 监听器。

import Dispatch
import Foundation

/// 特权 XPC 守护进程主入口，装配默认拒绝签名鉴权器与白名单命令执行器。
@main
enum OhMyMacPrivilegedHelperMain {
  /// 初始化并启动常驻 Mach XPC 服务监听器，并在整个生命周期内保活监听器引用。
  static func main() {
    let auditValidator = PrivilegedHelperAuditValidator.forCurrentProcess()
    let executor = PrivilegedHelperExecutor()
    let listener = PrivilegedHelperListener(
      machServiceName: PrivilegedHelperConstants.machServiceName,
      auditValidator: auditValidator,
      executor: executor
    )
    listener.startAndRun()
    withExtendedLifetime(listener) {
      dispatchMain()
    }
  }
}
