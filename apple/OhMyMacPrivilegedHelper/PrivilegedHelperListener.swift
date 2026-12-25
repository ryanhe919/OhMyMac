// 实现特权 LaunchDaemon 的 NSXPCListener 代理，结合 macOS 逐消息签名约束与 audit_token_t 双重强制鉴权。

import Darwin
import Foundation

/// 负责监听 Mach XPC 服务并在连接导出前完成逐消息代码签名与 audit_token_t 双重鉴权的监听器代理。
final class PrivilegedHelperListener: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
  private static let auditTokenKey = "auditToken"  // NSXPCConnection 提取来电 audit_token_t 的 KVC 键名

  private let xpcListener: NSXPCListener
  private let auditValidator: PrivilegedHelperAuditValidator
  private let executor: PrivilegedHelperExecutor
  private let enforcedRequirement: String?

  /// 使用 Mach 服务名、签名鉴权器与白名单命令执行器初始化特权 XPC 监听器。
  init(
    machServiceName: String,
    auditValidator: PrivilegedHelperAuditValidator,
    executor: PrivilegedHelperExecutor
  ) {
    self.xpcListener = NSXPCListener(machServiceName: machServiceName)
    self.auditValidator = auditValidator
    self.executor = executor
    self.enforcedRequirement = try? auditValidator.designatedRequirement()
    super.init()
  }

  /// 在激活监听前向 NSXPCListener 注册逐消息代码签名约束（无有效 Team ID 时默认全拒）。
  func startAndRun() {
    xpcListener.delegate = self
    if let enforcedRequirement {
      xpcListener.setConnectionCodeSigningRequirement(enforcedRequirement)
    }
    xpcListener.resume()
  }

  /// 在接受任何新 XPC 连接前强制应用连接级代码签名约束并执行 audit_token_t 深度防御核验。
  func listener(
    _ listener: NSXPCListener,
    shouldAcceptNewConnection newConnection: NSXPCConnection
  ) -> Bool {
    _ = listener
    guard let enforcedRequirement else {
      return false
    }
    newConnection.setCodeSigningRequirement(enforcedRequirement)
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

  /// 先检测选择器响应性再以类型与字节长度双校验方式安全提取原始 audit_token_t。
  private func extractAuditToken(from connection: NSXPCConnection) -> audit_token_t? {
    let auditSelector = Selector((Self.auditTokenKey))
    guard connection.responds(to: auditSelector),
      let rawValue = connection.value(forKey: Self.auditTokenKey) as? NSValue
    else {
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
