// 为核心引擎协议提供隐私痕迹扫描、选择性清理与 Cookie 站点白名单管理的默认实现及便捷重载。

import Foundation

extension OhMyMacEngineProtocol {
  /// 默认返回空的隐私痕迹只读扫描结果报告。
  public func scanPrivacyTraces(operationID: String?) async throws -> PrivacyScanReport {
    PrivacyScanReport()
  }

  /// 省略操作标识的便捷隐私痕迹扫描重载。
  public func scanPrivacyTraces() async throws -> PrivacyScanReport {
    try await scanPrivacyTraces(operationID: nil)
  }

  /// 默认校验非空目标并返回空的隐私清理汇总报告。
  public func cleanPrivacyTraces(
    findingIDs: [String],
    dryRun: Bool,
    operationID: String?
  ) async throws -> PrivacyCleanReport {
    guard !findingIDs.isEmpty else {
      throw OhMyMacEngineError.invalidArgument("at least one privacy finding id is required")
    }
    return PrivacyCleanReport(dryRun: dryRun)
  }

  /// 默认返回空的持久化 Cookie 站点白名单列表。
  public func listCookieWhitelist() throws -> [String] {
    []
  }

  /// 默认校验域名非空并返回包含该域名的单元素列表。
  public func addCookieWhitelistDomain(_ domain: String) throws -> [String] {
    let trimmed = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    guard !trimmed.isEmpty else {
      throw OhMyMacEngineError.invalidArgument("cookie whitelist domain cannot be empty")
    }
    return [trimmed]
  }

  /// 默认返回移除后的空 Cookie 站点白名单列表。
  public func removeCookieWhitelistDomain(_ domain: String) throws -> [String] {
    []
  }
}
