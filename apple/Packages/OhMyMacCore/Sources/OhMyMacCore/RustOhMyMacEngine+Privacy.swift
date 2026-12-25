// 通过 UniFFI 桥接隐私痕迹扫描、选择性清理与持久化 Cookie 站点白名单管理接口。

import Foundation
internal import OhMyMacCoreBindings

extension RustOhMyMacEngine {
  /// 异步扫描浏览器隐私痕迹、系统最近记录与首选 Wi-Fi 历史。
  public func scanPrivacyTraces(operationID: String?) async throws -> PrivacyScanReport {
    do {
      let raw = try await handle.scanPrivacyTraces(operationId: operationID)
      return Self.mapPrivacyScanReport(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 异步执行选定隐私条目的清理或预演并保护运行中浏览器与白名单登录态。
  public func cleanPrivacyTraces(
    findingIDs: [String],
    dryRun: Bool,
    operationID: String?
  ) async throws -> PrivacyCleanReport {
    do {
      let raw = try await handle.cleanPrivacyTraces(
        findingIds: findingIDs,
        dryRun: dryRun,
        operationId: operationID
      )
      return Self.mapPrivacyCleanReport(raw)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 查询 SQLite 中持久化保存的全部 Cookie 站点白名单域名列表。
  public func listCookieWhitelist() throws -> [String] {
    do {
      return try handle.listCookieWhitelist()
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 校验并持久化添加一条 Cookie 站点白名单域名，返回更新后的完整有序列表。
  public func addCookieWhitelistDomain(_ domain: String) throws -> [String] {
    do {
      return try handle.addCookieWhitelistDomain(domain: domain)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 从持久化存储中移除一条 Cookie 站点白名单域名并返回更新后的完整有序列表。
  public func removeCookieWhitelistDomain(_ domain: String) throws -> [String] {
    do {
      return try handle.removeCookieWhitelistDomain(domain: domain)
    } catch let error as FfiError {
      throw Self.mapError(error)
    }
  }

  /// 将 FFI 隐私类别枚举转换为 Swift 领域隐私类别枚举。
  static func mapPrivacyCategory(_ raw: FfiPrivacyCategory) -> PrivacyCategory {
    switch raw {
    case .browserHistory: .browserHistory
    case .browserDownloads: .browserDownloads
    case .browserSearchHistory: .browserSearchHistory
    case .browserCookies: .browserCookies
    case .browserAutofill: .browserAutofill
    case .browserCache: .browserCache
    case .browserSession: .browserSession
    case .systemRecentItems: .systemRecentItems
    case .wifiHistory: .wifiHistory
    }
  }

  /// 将 FFI 浏览器类型枚举转换为 Swift 领域浏览器类型枚举。
  static func mapBrowserKind(_ raw: FfiBrowserKind) -> BrowserKind {
    switch raw {
    case .safari: .safari
    case .chrome: .chrome
    case .arc: .arc
    case .edge: .edge
    case .firefox: .firefox
    case .brave: .brave
    }
  }

  /// 将 FFI 单条隐私发现记录转换为 Swift 领域模型。
  static func mapPrivacyFinding(_ raw: FfiPrivacyFinding) -> PrivacyFinding {
    PrivacyFinding(
      id: raw.id,
      category: mapPrivacyCategory(raw.category),
      browser: raw.browser.map(mapBrowserKind),
      profileName: raw.profileName,
      title: raw.title,
      subtitle: raw.subtitle,
      targetPath: raw.targetPath,
      ssid: raw.ssid,
      wifiInterface: raw.wifiInterface,
      sizeBytes: raw.sizeBytes,
      itemCount: raw.itemCount,
      browserRunning: raw.browserRunning,
      requiresFda: raw.requiresFda,
      whitelistedCookieCount: raw.whitelistedCookieCount,
      isSelectable: raw.isSelectable
    )
  }

  /// 将 FFI 隐私扫描汇总报告转换为 Swift 领域模型。
  static func mapPrivacyScanReport(_ raw: FfiPrivacyScanReport) -> PrivacyScanReport {
    PrivacyScanReport(
      findings: raw.findings.map(mapPrivacyFinding),
      cookieWhitelist: raw.cookieWhitelist,
      runningBrowsers: raw.runningBrowsers.map(mapBrowserKind),
      safariFdaRestricted: raw.safariFdaRestricted,
      totalSizeBytes: raw.totalSizeBytes,
      totalItemCount: raw.totalItemCount,
      warnings: raw.warnings,
      durationMs: raw.durationMs,
      scannedAtEpochSecs: raw.scannedAtEpochSecs
    )
  }

  /// 将 FFI 单条隐私清理回执转换为 Swift 领域模型。
  static func mapPrivacyCleanOutcome(_ raw: FfiPrivacyCleanOutcome) -> PrivacyCleanOutcome {
    PrivacyCleanOutcome(
      findingID: raw.findingId,
      succeeded: raw.succeeded,
      itemsRemoved: raw.itemsRemoved,
      bytesReclaimed: raw.bytesReclaimed,
      preservedWhitelistedCookies: raw.preservedWhitelistedCookies,
      skippedReason: raw.skippedReason,
      error: raw.error
    )
  }

  /// 将 FFI 隐私清理汇总报告转换为 Swift 领域模型。
  static func mapPrivacyCleanReport(_ raw: FfiPrivacyCleanReport) -> PrivacyCleanReport {
    PrivacyCleanReport(
      dryRun: raw.dryRun,
      outcomes: raw.outcomes.map(mapPrivacyCleanOutcome),
      cleanedCount: raw.cleanedCount,
      skippedCount: raw.skippedCount,
      failedCount: raw.failedCount,
      totalReclaimedBytes: raw.totalReclaimedBytes,
      warnings: raw.warnings,
      durationMs: raw.durationMs
    )
  }
}
