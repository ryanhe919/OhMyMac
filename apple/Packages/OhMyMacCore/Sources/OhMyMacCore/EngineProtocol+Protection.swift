// 为核心引擎协议提供全机 TCC 应用隐私权限全局只读审计的默认实现。

import Foundation

extension OhMyMacEngineProtocol {
  /// 默认结合当前已安装软件资产清单执行只读全机 TCC 数据库权限审计。
  public func auditGlobalTccPermissions() async -> TccGlobalAuditReport {
    var software = cachedSoftware()
    if software.isEmpty, let persisted = try? loadPersistedSoftwareSnapshot() {
      software = persisted
    }
    if software.isEmpty, let scanned = try? await scanSoftware(onProgress: nil) {
      software = scanned
    }
    return await TccPermissionInspector.auditGlobal(installedSoftware: software)
  }
}
