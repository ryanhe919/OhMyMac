// 提供安全与隐私权限审计中心的可变模拟状态、双语样本夹具与撤销模拟实现。

import Foundation

/// 维护模拟引擎中安全与隐私权限审计的可变条目状态与调用观测记录。
public final class MockProtectionState: @unchecked Sendable {
  let lock = NSLock()
  var customEntries: [TccAuditEntry]?
  var userDBRestricted = false
  var systemDBRestricted = false
  var isEmptyScenario = false
  var revokedPairs: [(service: String, bundleID: String)] = []
  var forcedFailureServices: Set<String> = []

  /// 初始化默认模拟权限审计状态容器。
  public init() {}

  /// 将当前模拟权限审计状态切换为空数据场景。
  public func configureEmpty() {
    lock.withLock {
      isEmptyScenario = true
      customEntries = []
      userDBRestricted = false
      systemDBRestricted = false
    }
  }

  /// 覆写模拟引擎返回的全机权限条目及数据库受限状态标记。
  public func configure(
    entries: [TccAuditEntry],
    userDBRestricted: Bool = false,
    systemDBRestricted: Bool = false
  ) {
    lock.withLock {
      isEmptyScenario = false
      customEntries = entries
      self.userDBRestricted = userDBRestricted
      self.systemDBRestricted = systemDBRestricted
    }
  }

  /// 配置在模拟撤销时强制返回失败的服务名称集合。
  public func setForcedFailureServices(_ services: Set<String>) {
    lock.withLock {
      forcedFailureServices = services
    }
  }

  /// 返回按时间顺序记录的全部模拟权限撤销调用参数。
  public var recordedRevocations: [(service: String, bundleID: String)] {
    lock.withLock { revokedPairs }
  }
}

/// 描述模拟 TCC 样本夹具中单个应用的静态身份与签名元数据。
private struct MockTccAppSpec {
  let bundleID: String
  let displayName: String
  let isInstalled: Bool
  let installPath: String?
  let codeSignStatus: CodeSignStatus
  let isAppleSystemApp: Bool
}

extension MockOhMyMacEngine {
  private static let fixedAuditEpochSecs: Int64 = 1_766_550_000  // 视觉回归与测试使用的确定性扫描时间戳

  private static let screenStudioSpec = MockTccAppSpec(  // 持有录屏与辅助功能高危组合的已安装应用夹具
    bundleID: "com.screenstudio.recorder",
    displayName: "ScreenStudio Pro",
    isInstalled: true,
    installPath: "/Applications/ScreenStudio Pro.app",
    codeSignStatus: .signedValid,
    isAppleSystemApp: false
  )

  private static let raycastSpec = MockTccAppSpec(  // 常规效率工具已安装应用夹具
    bundleID: "com.raycast.macos",
    displayName: "Raycast",
    isInstalled: true,
    installPath: "/Applications/Raycast.app",
    codeSignStatus: .signedValid,
    isAppleSystemApp: false
  )

  private static let surgeSpec = MockTccAppSpec(  // 持有完全磁盘访问系统独占权限的应用夹具
    bundleID: "com.nssurge.surge-mac",
    displayName: "Surge",
    isInstalled: true,
    installPath: "/Applications/Surge.app",
    codeSignStatus: .signedValid,
    isAppleSystemApp: false
  )

  private static let unsignedMacroSpec = MockTccAppSpec(  // 未签名且持有输入监控与辅助功能组合的高危应用夹具
    bundleID: "com.example.unsignedmacro",
    displayName: "UnsignedMacroTool",
    isInstalled: true,
    installPath: "/Applications/UnsignedMacroTool.app",
    codeSignStatus: .unsigned,
    isAppleSystemApp: false
  )

  private static let legacyMeetSpec = MockTccAppSpec(  // 已卸载但仍残留多项权限的孤立应用夹具
    bundleID: "com.legacy.meetclient",
    displayName: "LegacyMeet",
    isInstalled: false,
    installPath: nil,
    codeSignStatus: .unknown,
    isAppleSystemApp: false
  )

  private static let zoomSpec = MockTccAppSpec(  // 同时包含已授权与已拒绝记录的视频会议应用夹具
    bundleID: "us.zoom.xos",
    displayName: "Zoom",
    isInstalled: true,
    installPath: "/Applications/zoom.us.app",
    codeSignStatus: .signedValid,
    isAppleSystemApp: false
  )

  private static let finderSpec = MockTccAppSpec(  // 受系统保护禁止 tccutil 撤销的 Apple 系统应用夹具
    bundleID: "com.apple.finder",
    displayName: "Finder",
    isInstalled: true,
    installPath: "/System/Library/CoreServices/Finder.app",
    codeSignStatus: .signedValid,
    isAppleSystemApp: true
  )

  /// 构造覆盖高危组合、签名异常、已卸载遗留与系统设置独占项的确定性权限审计样本报告。
  public static func makeSampleGlobalAuditReport(
    userDBRestricted: Bool = false,
    systemDBRestricted: Bool = false
  ) -> TccGlobalAuditReport {
    let rawEntries = makeSampleTccAuditEntries(includeSystemScope: !systemDBRestricted)
    return TccPermissionInspector.buildReport(
      entries: rawEntries,
      userDBRestricted: userDBRestricted,
      systemDBRestricted: systemDBRestricted,
      scannedAtEpochSecs: fixedAuditEpochSecs
    )
  }

  /// 构造缺少完全磁盘访问权限时系统数据库受限但用户数据库可见的降级审计样本报告。
  public static func makeRestrictedSystemDBAuditReport() -> TccGlobalAuditReport {
    makeSampleGlobalAuditReport(userDBRestricted: false, systemDBRestricted: true)
  }

  /// 返回不包含任何授权记录的空权限审计报告样本。
  public static var emptyGlobalAuditReport: TccGlobalAuditReport {
    TccGlobalAuditReport(scannedAtEpochSecs: fixedAuditEpochSecs)
  }

  /// 模拟异步执行全机 TCC 权限全局审计并动态按当前语言返回最新状态报告。
  public func auditGlobalTccPermissions() async -> TccGlobalAuditReport {
    if smartCareSimulatedDelayMs > 0 {
      try? await Task.sleep(for: .milliseconds(min(smartCareSimulatedDelayMs, 40)))
    }
    let snapshot = protectionMock.lock.withLock {
      (
        customEntries: protectionMock.customEntries,
        userRestricted: protectionMock.userDBRestricted,
        systemRestricted: protectionMock.systemDBRestricted,
        isEmpty: protectionMock.isEmptyScenario
      )
    }
    if snapshot.isEmpty {
      return TccGlobalAuditReport(
        userDBRestricted: snapshot.userRestricted,
        systemDBRestricted: snapshot.systemRestricted,
        scannedAtEpochSecs: Self.fixedAuditEpochSecs
      )
    }
    let baseEntries =
      snapshot.customEntries
      ?? Self.makeSampleTccAuditEntries(includeSystemScope: !snapshot.systemRestricted)
    return TccPermissionInspector.buildReport(
      entries: baseEntries,
      userDBRestricted: snapshot.userRestricted,
      systemDBRestricted: snapshot.systemRestricted,
      scannedAtEpochSecs: Self.fixedAuditEpochSecs
    )
  }

  /// 模拟校验并撤销指定应用的单条隐私权限授权记录。
  public func resetAppTccPermission(service: String, bundleID: String) async throws -> Bool {
    try TccPermissionInspector.validateRevocation(service: service, bundleID: bundleID)
    if smartCareSimulatedDelayMs > 0 {
      try await Task.sleep(for: .milliseconds(min(smartCareSimulatedDelayMs, 35)))
    }
    let failed = protectionMock.lock.withLock { () -> Bool in
      protectionMock.revokedPairs.append((service: service, bundleID: bundleID))
      if protectionMock.forcedFailureServices.contains(service) {
        return true
      }
      if protectionMock.customEntries == nil && !protectionMock.isEmptyScenario {
        protectionMock.customEntries = Self.makeSampleTccAuditEntries(
          includeSystemScope: !protectionMock.systemDBRestricted
        )
      }
      protectionMock.customEntries?.removeAll { entry in
        entry.clientBundleID.caseInsensitiveCompare(bundleID) == .orderedSame
          && entry.tccutilServiceName == service
      }
      return false
    }
    return !failed
  }

  /// 生成用于预览、单元测试与视觉回归的完整全机 TCC 权限审计条目样本。
  private static func makeSampleTccAuditEntries(includeSystemScope: Bool) -> [TccAuditEntry] {
    var entries: [TccAuditEntry] = [
      makeFixtureEntry(
        app: screenStudioSpec, service: "kTCCServiceMicrophone", allowed: true, scope: .user),
      makeFixtureEntry(
        app: screenStudioSpec, service: "kTCCServiceCamera", allowed: true, scope: .user),
      makeFixtureEntry(
        app: raycastSpec, service: "kTCCServiceAppleEvents", allowed: true, scope: .user),
      makeFixtureEntry(
        app: raycastSpec, service: "kTCCServiceCalendar", allowed: true, scope: .user),
      makeFixtureEntry(
        app: surgeSpec, service: "kTCCServiceSystemPolicyNetworkVolumes", allowed: true,
        scope: .user),
      makeFixtureEntry(
        app: legacyMeetSpec, service: "kTCCServiceCamera", allowed: true, scope: .user),
      makeFixtureEntry(
        app: legacyMeetSpec, service: "kTCCServiceMicrophone", allowed: true, scope: .user),
      makeFixtureEntry(app: zoomSpec, service: "kTCCServiceCamera", allowed: true, scope: .user),
      makeFixtureEntry(app: zoomSpec, service: "kTCCServicePhotos", allowed: false, scope: .user),
    ]
    if includeSystemScope {
      entries.append(contentsOf: makeSampleSystemScopeEntries())
    }
    return entries
  }

  /// 生成系统级 TCC 数据库中的高危权限、签名异常与系统内置样本条目。
  private static func makeSampleSystemScopeEntries() -> [TccAuditEntry] {
    [
      makeFixtureEntry(
        app: screenStudioSpec, service: "kTCCServiceScreenCapture", allowed: true, scope: .system),
      makeFixtureEntry(
        app: screenStudioSpec, service: "kTCCServiceAccessibility", allowed: true, scope: .system),
      makeFixtureEntry(
        app: unsignedMacroSpec, service: "kTCCServiceListenEvent", allowed: true, scope: .system),
      makeFixtureEntry(
        app: unsignedMacroSpec, service: "kTCCServiceAccessibility", allowed: true, scope: .system),
      makeFixtureEntry(
        app: raycastSpec, service: "kTCCServiceAccessibility", allowed: true, scope: .system),
      makeFixtureEntry(
        app: surgeSpec, service: "kTCCServiceSystemPolicyAllFiles", allowed: true, scope: .system),
      makeFixtureEntry(
        app: legacyMeetSpec, service: "kTCCServiceScreenCapture", allowed: true, scope: .system),
      makeFixtureEntry(
        app: finderSpec, service: "kTCCServiceSystemPolicyAllFiles", allowed: true, scope: .system),
    ]
  }

  /// 按当前生效语言动态解析服务展示名称并构造单条权限审计样本条目。
  private static func makeFixtureEntry(
    app: MockTccAppSpec,
    service: String,
    allowed: Bool,
    scope: TccPermissionScope
  ) -> TccAuditEntry {
    let info = TccPermissionInspector.serviceDisplayInfo(for: service)
    let settingsOnly =
      service == "kTCCServiceSystemPolicyAllFiles" || app.isAppleSystemApp
    return TccAuditEntry(
      clientBundleID: app.bundleID,
      clientDisplayName: app.displayName,
      clientType: .bundleID,
      service: service,
      tccutilServiceName: info.tccutilName,
      serviceDisplayName: info.displayName,
      symbolName: info.symbolName,
      allowed: allowed,
      scope: scope,
      riskLevel: info.riskLevel,
      settingsURL: info.settingsURL,
      lastModifiedEpochSecs: fixedAuditEpochSecs,
      isInstalled: app.isInstalled,
      installPath: app.installPath,
      codeSignStatus: app.codeSignStatus,
      isAppleSystemApp: app.isAppleSystemApp,
      canRevokeViaTccutil: !settingsOnly && info.tccutilName != nil
    )
  }
}
