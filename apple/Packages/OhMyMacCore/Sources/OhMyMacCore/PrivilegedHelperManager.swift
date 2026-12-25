// 管理主应用代码签名探测、SMAppService 守护进程生命周期状态机与特权执行模式自动降级决策。

import Foundation
import Observation
import Security
import ServiceManagement

/// 描述主应用当前代码签名就绪状态与内置特权助手资源完整性快照。
public struct AppCodeSigningSnapshot: Sendable, Equatable {
  public let isSignedWithDeveloperID: Bool
  public let isAdHocSigned: Bool
  public let teamID: String?
  public let bundleIdentifier: String?
  public let hasEmbeddedDaemonPlist: Bool
  public let hasEmbeddedHelperBinary: Bool

  /// 初始化应用代码签名与内置特权助手探测快照。
  public init(
    isSignedWithDeveloperID: Bool,
    isAdHocSigned: Bool,
    teamID: String?,
    bundleIdentifier: String?,
    hasEmbeddedDaemonPlist: Bool,
    hasEmbeddedHelperBinary: Bool = true
  ) {
    self.isSignedWithDeveloperID = isSignedWithDeveloperID
    self.isAdHocSigned = isAdHocSigned
    self.teamID = teamID
    self.bundleIdentifier = bundleIdentifier
    self.hasEmbeddedDaemonPlist = hasEmbeddedDaemonPlist
    self.hasEmbeddedHelperBinary = hasEmbeddedHelperBinary
  }

  /// 当前构建是否同时满足 Developer ID 签名与内置守护进程清单就绪条件。
  public var isHelperRegistrationEligible: Bool {
    isSignedWithDeveloperID
      && PrivilegedHelperAuditValidator.isValidTeamIdentifier(teamID)
      && hasEmbeddedDaemonPlist
  }
}

/// 抽象主应用代码签名与内置资源探测器以便在单元测试中注入确定性构建状态。
public protocol AppCodeSigningProbing: Sendable {
  /// 探测当前运行应用的代码签名身份、Team ID 与内置 LaunchDaemon 资源状态。
  func probeCurrentApp() -> AppCodeSigningSnapshot
}

/// 基于 Security 框架与 Bundle 布局的生产级应用代码签名探测器。
public struct AppCodeSigningProbe: AppCodeSigningProbing, Sendable {
  private let bundleURL: URL

  /// 使用指定应用包路径初始化代码签名探测器（默认使用当前主应用包）。
  public init(bundleURL: URL = Bundle.main.bundleURL) {
    self.bundleURL = bundleURL
  }

  /// 通过 SecCodeCopySelf 与 SecCodeCopySigningInformation 检测当前是否具备有效 Developer ID 签名。
  public func probeCurrentApp() -> AppCodeSigningSnapshot {
    let daemonPlistURL = bundleURL.appendingPathComponent(
      PrivilegedHelperConstants.daemonPlistRelativePath
    )
    let helperBinaryURL = bundleURL.appendingPathComponent(
      PrivilegedHelperConstants.helperBinaryRelativePath
    )
    let hasDaemonPlist = FileManager.default.fileExists(atPath: daemonPlistURL.path)
    let hasHelperBinary = FileManager.default.isExecutableFile(atPath: helperBinaryURL.path)

    var selfCode: SecCode?
    guard SecCodeCopySelf([], &selfCode) == errSecSuccess, let resolvedSelf = selfCode else {
      return AppCodeSigningSnapshot(
        isSignedWithDeveloperID: false,
        isAdHocSigned: false,
        teamID: nil,
        bundleIdentifier: Bundle.main.bundleIdentifier,
        hasEmbeddedDaemonPlist: hasDaemonPlist,
        hasEmbeddedHelperBinary: hasHelperBinary
      )
    }

    var staticCode: SecStaticCode?
    guard SecCodeCopyStaticCode(resolvedSelf, [], &staticCode) == errSecSuccess,
      let resolvedStatic = staticCode
    else {
      return AppCodeSigningSnapshot(
        isSignedWithDeveloperID: false,
        isAdHocSigned: false,
        teamID: nil,
        bundleIdentifier: Bundle.main.bundleIdentifier,
        hasEmbeddedDaemonPlist: hasDaemonPlist,
        hasEmbeddedHelperBinary: hasHelperBinary
      )
    }

    var infoDict: CFDictionary?
    let infoFlags = SecCSFlags(rawValue: kSecCSSigningInformation)
    guard SecCodeCopySigningInformation(resolvedStatic, infoFlags, &infoDict) == errSecSuccess,
      let dictionary = infoDict as? [String: Any]
    else {
      return AppCodeSigningSnapshot(
        isSignedWithDeveloperID: false,
        isAdHocSigned: false,
        teamID: nil,
        bundleIdentifier: Bundle.main.bundleIdentifier,
        hasEmbeddedDaemonPlist: hasDaemonPlist,
        hasEmbeddedHelperBinary: hasHelperBinary
      )
    }

    let bundleID = dictionary[kSecCodeInfoIdentifier as String] as? String
    let teamID = dictionary[kSecCodeInfoTeamIdentifier as String] as? String
    let rawFlags = (dictionary[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
    let isAdHoc = (rawFlags & SecCodeSignatureFlags.adhoc.rawValue) != 0
    let isDevID = verifyDeveloperIDSignature(
      code: resolvedSelf,
      bundleID: bundleID,
      teamID: teamID,
      isAdHoc: isAdHoc
    )

    return AppCodeSigningSnapshot(
      isSignedWithDeveloperID: isDevID,
      isAdHocSigned: isAdHoc,
      teamID: PrivilegedHelperAuditValidator.isValidTeamIdentifier(teamID) ? teamID : nil,
      bundleIdentifier: bundleID,
      hasEmbeddedDaemonPlist: hasDaemonPlist,
      hasEmbeddedHelperBinary: hasHelperBinary
    )
  }

  /// 验证当前进程动态签名是否通过严格的 Apple Developer ID Designated Requirement。
  private func verifyDeveloperIDSignature(
    code: SecCode,
    bundleID: String?,
    teamID: String?,
    isAdHoc: Bool
  ) -> Bool {
    guard !isAdHoc,
      let bundleID,
      let teamID,
      PrivilegedHelperAuditValidator.isValidTeamIdentifier(teamID),
      let requirementString = try? PrivilegedHelperAuditValidator.buildDesignatedRequirement(
        bundleIdentifier: bundleID,
        teamIdentifier: teamID
      )
    else {
      return false
    }
    var requirement: SecRequirement?
    guard
      SecRequirementCreateWithString(requirementString as CFString, [], &requirement)
        == errSecSuccess,
      let resolvedRequirement = requirement
    else {
      return false
    }
    return SecCodeCheckValidity(code, [], resolvedRequirement) == errSecSuccess
  }
}

/// 表示 SMAppService.daemon(plistName:) 的可测试守护进程注册状态枚举。
public enum PrivilegedDaemonServiceStatus: String, Sendable, Equatable, CaseIterable {
  case enabled
  case requiresApproval
  case notRegistered
  case notFound
  case unavailable
}

/// 抽象 SMAppService.daemon 控制器协议以便单元测试无需 root 权限验证全状态机转换。
public protocol PrivilegedDaemonServiceControlling: Sendable {
  /// 查询当前 LaunchDaemon 在系统 ServiceManagement 中的实时状态。
  func currentStatus() -> PrivilegedDaemonServiceStatus
  /// 向 macOS 注册特权 XPC LaunchDaemon 后台服务。
  func register() throws
  /// 从 macOS 注销并卸载特权 XPC LaunchDaemon 后台服务。
  func unregister() throws
  /// 打开 macOS 系统设置中的“登录项与扩展”面板引导用户批准守护进程。
  @MainActor func openLoginItemsSettings()
}

/// 基于 ServiceManagement.SMAppService.daemon 的生产级守护进程控制器。
public struct SMAppServicePrivilegedDaemonController: PrivilegedDaemonServiceControlling, Sendable {
  private static let loginItemsSettingsURLString =  // 系统设置登录项与扩展面板深度链接地址
    "x-apple.systempreferences:com.apple.LoginItems-Settings.extension"

  private let plistName: String

  /// 使用指定 LaunchDaemon plist 文件名初始化 SMAppService 控制器。
  public init(plistName: String = PrivilegedHelperConstants.daemonPlistName) {
    self.plistName = plistName
  }

  /// 读取 SMAppService.daemon(plistName:) 的当前注册状态并映射为领域枚举。
  public func currentStatus() -> PrivilegedDaemonServiceStatus {
    Self.mapServiceStatus(SMAppService.daemon(plistName: plistName).status)
  }

  /// 调用 SMAppService.daemon(plistName:).register() 注册特权守护进程。
  public func register() throws {
    try SMAppService.daemon(plistName: plistName).register()
  }

  /// 调用 SMAppService.daemon(plistName:).unregister() 卸载特权守护进程。
  public func unregister() throws {
    try SMAppService.daemon(plistName: plistName).unregister()
  }

  /// 在 macOS 系统设置中打开“登录项与扩展”页面以便用户启用已注册的守护进程。
  @MainActor
  public func openLoginItemsSettings() {
    guard let url = URL(string: Self.loginItemsSettingsURLString) else { return }
    _ = MacOSHostServices.openExternalURL(url)
  }

  /// 将 ServiceManagement 原生状态映射为可测试领域状态枚举。
  static func mapServiceStatus(_ status: SMAppService.Status) -> PrivilegedDaemonServiceStatus {
    switch status {
    case .enabled:
      return .enabled
    case .requiresApproval:
      return .requiresApproval
    case .notRegistered:
      return .notRegistered
    case .notFound:
      return .notFound
    @unknown default:
      return .unavailable
    }
  }
}

/// 枚举特权执行链路自动回退至现有 askpass 授权通道的具体原因。
public enum PrivilegedFallbackReason: String, Sendable, Equatable, CaseIterable {
  case unsignedOrAdHocBuild
  case missingEmbeddedDaemonPlist
  case helperNotInstalled
  case helperRequiresApproval
  case helperConnectionUnavailable
  case serviceNotFound

  /// 返回回退原因面向界面展示的本地化说明文案。
  public var localizedSummary: String {
    switch self {
    case .unsignedOrAdHocBuild:
      return L10n.tr("settings.helper.fallback.unsigned")
    case .missingEmbeddedDaemonPlist:
      return L10n.tr("settings.helper.fallback.missingPlist")
    case .helperNotInstalled:
      return L10n.tr("settings.helper.fallback.notInstalled")
    case .helperRequiresApproval:
      return L10n.tr("settings.helper.fallback.requiresApproval")
    case .helperConnectionUnavailable:
      return L10n.tr("settings.helper.fallback.connectionUnavailable")
    case .serviceNotFound:
      return L10n.tr("settings.helper.fallback.serviceNotFound")
    }
  }
}

/// 标识特权 XPC 助手在设置页与路由器中的高阶生命周期状态。
public enum PrivilegedHelperState: Equatable, Sendable {
  case active
  case requiresApproval
  case notRegistered
  case unsignedFallback(reason: PrivilegedFallbackReason)
}

/// 标识当前系统实际生效的特权命令执行通道。
public enum PrivilegedExecutionMode: Equatable, Sendable {
  case privilegedXPCHelper
  case askpassFallback(reason: PrivilegedFallbackReason)

  /// 当前是否处于已签名且已激活的特权 XPC 助手直连模式。
  public var isXPCHelperActive: Bool {
    self == .privilegedXPCHelper
  }
}

extension PrivilegedCapability {
  /// 返回五项白名单特权能力面向用户展示的本地化短标签。
  public var localizedTitle: String {
    switch self {
    case .flushDNS:
      return L10n.tr("settings.helper.capability.flushDNS")
    case .purgeRAM:
      return L10n.tr("settings.helper.capability.purgeRAM")
    case .thinSnapshots:
      return L10n.tr("settings.helper.capability.thinSnapshots")
    case .launchctlDaemon:
      return L10n.tr("settings.helper.capability.launchctlDaemon")
    case .trashRootOwnedPath:
      return L10n.tr("settings.helper.capability.trashRootOwnedPath")
    }
  }
}

/// 供界面与执行路由共享的可观测特权助手生命周期状态管理器。
@Observable
@MainActor
public final class PrivilegedHelperManager {
  public private(set) var signingSnapshot: AppCodeSigningSnapshot
  public private(set) var daemonStatus: PrivilegedDaemonServiceStatus
  public private(set) var helperState: PrivilegedHelperState
  public private(set) var lastActionError: String?
  public private(set) var isRefreshing = false

  private let codeSigningProbe: any AppCodeSigningProbing
  private let daemonController: any PrivilegedDaemonServiceControlling

  /// 使用可注入的代码签名探测器与守护进程控制器初始化特权助手管理器。
  public init(
    codeSigningProbe: any AppCodeSigningProbing = AppCodeSigningProbe(),
    daemonController: any PrivilegedDaemonServiceControlling =
      SMAppServicePrivilegedDaemonController()
  ) {
    self.codeSigningProbe = codeSigningProbe
    self.daemonController = daemonController
    let initialSigning = codeSigningProbe.probeCurrentApp()
    let initialDaemon = daemonController.currentStatus()
    self.signingSnapshot = initialSigning
    self.daemonStatus = initialDaemon
    self.helperState = Self.resolveState(signing: initialSigning, daemon: initialDaemon)
  }

  /// 计算当前实际生效的特权执行模式（仅在已签名且助手已启用时走 XPC 通道）。
  public var effectiveExecutionMode: PrivilegedExecutionMode {
    switch helperState {
    case .active:
      return .privilegedXPCHelper
    case .requiresApproval:
      return .askpassFallback(reason: .helperRequiresApproval)
    case .notRegistered:
      return .askpassFallback(reason: .helperNotInstalled)
    case .unsignedFallback(let reason):
      return .askpassFallback(reason: reason)
    }
  }

  /// 当前构建与状态是否允许执行注册安装特权助手操作。
  public var canInstallHelper: Bool {
    signingSnapshot.isHelperRegistrationEligible && helperState != .active
  }

  /// 当前构建与状态是否允许执行注销卸载特权助手操作。
  public var canUninstallHelper: Bool {
    signingSnapshot.isHelperRegistrationEligible
      && (daemonStatus == .enabled || daemonStatus == .requiresApproval)
  }

  /// 重新探测主应用签名状态与 SMAppService 守护进程状态并刷新生效执行模式。
  public func refreshStatus() {
    isRefreshing = true
    let latestSigning = codeSigningProbe.probeCurrentApp()
    let latestDaemon = daemonController.currentStatus()
    signingSnapshot = latestSigning
    daemonStatus = latestDaemon
    helperState = Self.resolveState(signing: latestSigning, daemon: latestDaemon)
    if helperState == .active {
      lastActionError = nil
    }
    isRefreshing = false
  }

  /// 注册特权 XPC LaunchDaemon 并在未签名构建或系统拒绝时安全保留 askpass 回退链路。
  @discardableResult
  public func registerHelper() -> Bool {
    refreshStatus()
    guard signingSnapshot.isHelperRegistrationEligible else {
      lastActionError = L10n.tr("settings.helper.error.unsignedNotEligible")
      return false
    }
    do {
      try daemonController.register()
      lastActionError = nil
      refreshStatus()
      return true
    } catch {
      lastActionError = error.localizedDescription
      refreshStatus()
      return false
    }
  }

  /// 注销已注册的特权 XPC LaunchDaemon 并同步刷新状态。
  @discardableResult
  public func unregisterHelper() -> Bool {
    do {
      try daemonController.unregister()
      lastActionError = nil
      refreshStatus()
      return true
    } catch {
      lastActionError = error.localizedDescription
      refreshStatus()
      return false
    }
  }

  /// 打开 macOS 系统设置中的“登录项与扩展”面板引导用户批准后台守护进程。
  public func openLoginItemsSettings() {
    daemonController.openLoginItemsSettings()
  }

  /// 依据代码签名快照与守护进程注册状态推导高阶特权助手生命周期状态。
  public static func resolveState(
    signing: AppCodeSigningSnapshot,
    daemon: PrivilegedDaemonServiceStatus
  ) -> PrivilegedHelperState {
    guard signing.isSignedWithDeveloperID,
      PrivilegedHelperAuditValidator.isValidTeamIdentifier(signing.teamID)
    else {
      return .unsignedFallback(reason: .unsignedOrAdHocBuild)
    }
    guard signing.hasEmbeddedDaemonPlist else {
      return .unsignedFallback(reason: .missingEmbeddedDaemonPlist)
    }
    switch daemon {
    case .enabled:
      return .active
    case .requiresApproval:
      return .requiresApproval
    case .notRegistered:
      return .notRegistered
    case .notFound, .unavailable:
      return .unsignedFallback(reason: .serviceNotFound)
    }
  }
}
