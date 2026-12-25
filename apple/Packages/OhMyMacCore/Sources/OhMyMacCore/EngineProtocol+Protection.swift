// 为核心引擎协议提供全机 TCC 应用隐私权限全局只读审计及冷启动签名元数据按需补齐的默认实现。

import Foundation

extension OhMyMacEngineProtocol {
  /// 默认结合已安装软件资产清单执行只读全机 TCC 数据库权限审计并按需补齐未知应用静态签名状态。
  public func auditGlobalTccPermissions() async -> TccGlobalAuditReport {
    var software = cachedSoftware()
    if software.isEmpty, let persisted = try? loadPersistedSoftwareSnapshot() {
      software = persisted
    }
    if software.isEmpty, let scanned = try? await scanSoftware(onProgress: nil) {
      software = scanned
    }
    let initialReport = await TccPermissionInspector.auditGlobal(installedSoftware: software)
    let auditedBundleIDs = Set(initialReport.entries.map { $0.clientBundleID.lowercased() })
    let unknownAppIDs =
      software
      .filter { item in
        item.isAppBundleCandidate
          && item.codeSignStatus == .unknown
          && item.bundleID.map { auditedBundleIDs.contains($0.lowercased()) } == true
      }
      .map(\.id)
    guard !unknownAppIDs.isEmpty,
      let enriched = try? await enrichSoftwareSecurityMetadata(
        appIDs: unknownAppIDs,
        operationID: nil
      )
    else {
      return initialReport
    }
    return TccPermissionInspector.applyingSoftwareSecurityMetadata(enriched, to: initialReport)
  }
}
