// 实现特权 LaunchDaemon 的 NSXPCListener 代理，在接管任何连接前强制校验来电进程 audit_token_t 与代码签名。

import Darwin
import Foundation

/// 负责监听 Mach XPC 服务并在连接导出前完成默认拒绝代码签名鉴权的监听器代理。
final class PrivilegedHelperListener: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
  private static let auditTokenKey = "auditToken"  // NSXPCConnection 提取来电 audit_token_t 的 KVC 键名

  private let xpcListener: NSXPCListener
  private let auditValidator: PrivilegedHelperAuditValidator
  private let executor: PrivilegedHelperExecutor

  /// 使用 Mach 服务名、签名鉴权器与白名单命令执行器初始化特权 XPC 监听器。
  init(
    machServiceName: String,
    auditValidator: PrivilegedHelperAuditValidator,
    executor: PrivilegedHelperExecutor
  ) {
    self.xpcListener = NSXPCListener(machServiceName: machServiceName)
    self.auditValidator = auditValidator
    self.executor = executor
    super.init()
  }

  /// 绑定自身代理并激活 Mach XPC 服务监听循环。
  func startAndRun() {
    xpcListener.delegate = self
    xpcListener.resume()
  }

  /// 在接受任何新 XPC 连接前校验来电 audit_token_t、Designated Requirement 与 Team ID。
  func listener(
    _ listener: NSXPCListener,
    shouldAcceptNewConnection newConnection: NSXPCConnection
  ) -> Bool {
    _ = listener
    guard let auditToken = extractAuditToken(from: newConnection) else {
      return false
    }
    do {
      _ = try auditValidator.verifyCaller(auditToken: auditToken)
    } catch {
      return false
    }
    newConnection.exportedInterface = PrivilegedHelperXPCInterfaceFactory.makeInterface()
    newConnection.exportedObject = executor
    newConnection.resume()
    return true
  }

  /// 以类型与字节长度双校验方式从 NSXPCConnection 安全提取原始 audit_token_t。
  private func extractAuditToken(from connection: NSXPCConnection) -> audit_token_t? {
    guard let rawValue = connection.value(forKey: Self.auditTokenKey) as? NSValue else {
      return nil
    }
    var encodedSize = 0
    NSGetSizeAndAlignment(rawValue.objCType, &encodedSize, nil)
    let expectedSize = MemoryLayout<audit_token_t>.size
    guard encodedSize == expectedSize else {
      return nil
    }
    var token = audit_token_t()
    rawValue.getValue(&token, size: expectedSize)
    return token
  }
}
