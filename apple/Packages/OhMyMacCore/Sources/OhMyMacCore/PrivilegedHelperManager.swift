// 管理主应用代码签名探测、SMAppService 守护进程生命周期状态机、异步状态刷新与特权执行模式自动降级决策。

import AppKit
import Foundation
import Observation
import Security
import ServiceManagement
import Synchronization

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

  /// 当前构建是否同时满足 Developer ID 签名、内置守护进程清单与助手可执行文件就绪条件。
  public var isHelperRegistrationEligible: Bool {
    isSignedWithDeveloperID
      && PrivilegedHelperAuditValidator.isValidTeamIdentifier(teamID)
      && hasEmbeddedDaemonPlist
      && hasEmbeddedHelperBinary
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
  private let signingInfoProvider:
    @Sendable () -> (code: SecCode, info: CurrentProcessCodeSigningInfo)?
  private let validityChecker: @Sendable (SecCode, SecRequirement) -> Bool

  /// 使用指定应用包路径初始化代码签名探测器（默认使用当前主应用包）。
  public init(bundleURL: URL = Bundle.main.bundleURL) {
    self.init(
      bundleURL: bundleURL,
      signingInfoProvider: { PrivilegedHelperAuditValidator.copyCurrentProcessSigningInfo() },
      validityChecker: { SecCodeCheckValidity($0, [], $1) == errSecSuccess }
    )
  }

  /// 供内部测试注入签名元数据与有效性判定钩子的代码签名探测器构造器。
  init(
    bundleURL: URL,
    signingInfoProvider:
      @escaping @Sendable () -> (code: SecCode, info: CurrentProcessCodeSigningInfo)?,
    validityChecker: @escaping @Sendable (SecCode, SecRequirement) -> Bool
  ) {
    self.bundleURL = bundleURL
    self.signingInfoProvider = signingInfoProvider
    self.validityChecker = validityChecker
  }

  /// 复用共享 SecCodeCopySelf 能力检测当前应用是否具备合规 Developer ID 与内置特权助手资源。
  public func probeCurrentApp() -> AppCodeSigningSnapshot {
    let daemonPlistURL = bundleURL.appendingPathComponent(
      PrivilegedHelperConstants.daemonPlistRelativePath
    )
    let helperBinaryURL = bundleURL.appendingPathComponent(
      PrivilegedHelperConstants.helperBinaryRelativePath
    )
    let hasDaemonPlist = FileManager.default.fileExists(atPath: daemonPlistURL.path)
    let hasHelperBinary = FileManager.default.isExecutableFile(atPath: helperBinaryURL.path)

    guard let (selfCode, info) = signingInfoProvider() else {
      return AppCodeSigningSnapshot(
        isSignedWithDeveloperID: false,
        isAdHocSigned: false,
        teamID: nil,
        bundleIdentifier: Bundle.main.bundleIdentifier,
        hasEmbeddedDaemonPlist: hasDaemonPlist,
        hasEmbeddedHelperBinary: hasHelperBinary
      )
    }

    let isDevID = verifyDeveloperIDSignature(code: selfCode, info: info)
    return AppCodeSigningSnapshot(
      isSignedWithDeveloperID: isDevID,
      isAdHocSigned: info.isAdHocSigned,
      teamID: info.teamIdentifier,
      bundleIdentifier: info.bundleIdentifier,
      hasEmbeddedDaemonPlist: hasDaemonPlist,
      hasEmbeddedHelperBinary: hasHelperBinary
    )
  }

  /// 验证当前主应用满足 Bundle ID 精确匹配、Hardened Runtime、动态有效位与 Apple Developer ID 要求。
  private func verifyDeveloperIDSignature(
    code: SecCode,
    info: CurrentProcessCodeSigningInfo
  ) -> Bool {
    guard !info.isAdHocSigned,
      info.hasHardenedRuntime,
      info.isDynamicallyValid,
      let bundleID = info.bundleIdentifier,
      bundleID == PrivilegedHelperConstants.appBundleIdentifier,
      let teamID = info.teamIdentifier,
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
    return validityChecker(code, resolvedRequirement)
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
  private let statusProvider: @Sendable () -> SMAppService.Status
  private let registerAction: @Sendable () throws -> Void
  private let unregisterAction: @Sendable () throws -> Void
  private let openSettingsAction: @MainActor @Sendable () -> Void

  /// 使用指定 LaunchDaemon plist 文件名初始化 SMAppService 控制器。
  public init(plistName: String = PrivilegedHelperConstants.daemonPlistName) {
    self.init(
      statusProvider: { SMAppService.daemon(plistName: plistName).status },
      registerAction: { try SMAppService.daemon(plistName: plistName).register() },
      unregisterAction: { try SMAppService.daemon(plistName: plistName).unregister() },
      openSettingsAction: { SMAppService.openSystemSettingsLoginItems() }
    )
  }

  /// 供内部测试注入无副作用 SMAppService 行为闭包的控制器构造器。
  init(
    statusProvider: @escaping @Sendable () -> SMAppService.Status,
    registerAction: @escaping @Sendable () throws -> Void,
    unregisterAction: @escaping @Sendable () throws -> Void,
    openSettingsAction: @escaping @MainActor @Sendable () -> Void
  ) {
    self.statusProvider = statusProvider
    self.registerAction = registerAction
    self.unregisterAction = unregisterAction
    self.openSettingsAction = openSettingsAction
  }

  /// 读取 SMAppService.daemon(plistName:) 的当前注册状态并映射为领域枚举。
  public func currentStatus() -> PrivilegedDaemonServiceStatus {
    Self.mapServiceStatus(statusProvider())
  }

  /// 调用 SMAppService.daemon(plistName:).register() 注册特权守护进程。
  public func register() throws {
    try registerAction()
  }

  /// 调用 SMAppService.daemon(plistName:).unregister() 卸载特权守护进程。
  public func unregister() throws {
    try unregisterAction()
  }

  /// 调用官方 SMAppService.openSystemSettingsLoginItems 打开系统登录项审批页面。
  @MainActor
  public func openLoginItemsSettings() {
    openSettingsAction()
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
  case missingEmbeddedHelperBinary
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
    case .missingEmbeddedHelperBinary:
      return L10n.tr("settings.helper.fallback.missingBinary")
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

/// 在严格并发下安全持有并释放应用激活通知令牌的内部封装盒。
private final class NotificationTokenBox: @unchecked Sendable {
  private let lock = NSLock()
  private var token: (any NSObjectProtocol)?

  /// 保存新注册的通知中心观察者令牌。
  func store(_ observer: any NSObjectProtocol) {
    lock.withLock { token = observer }
  }

  /// 释放已保存的通知观察者以防生命周期泄漏。
  func removeAll() {
    let existing = lock.withLock { () -> (any NSObjectProtocol)? in
      let old = token
      token = nil
      return old
    }
    if let existing {
      NotificationCenter.default.removeObserver(existing)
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
  public private(set) var isBusy = false

  private let codeSigningProbe: any AppCodeSigningProbing
  private let daemonController: any PrivilegedDaemonServiceControlling
  private let activationObserver = NotificationTokenBox()

  /// 使用可注入的代码签名探测器、守护进程控制器及激活刷新策略初始化特权助手管理器。
  public init(
    codeSigningProbe: any AppCodeSigningProbing = AppCodeSigningProbe(),
    daemonController: any PrivilegedDaemonServiceControlling =
      SMAppServicePrivilegedDaemonController(),
    observeAppActivation: Bool = true
  ) {
    self.codeSigningProbe = codeSigningProbe
    self.daemonController = daemonController
    let initialSigning = codeSigningProbe.probeCurrentApp()
    let initialDaemon = daemonController.currentStatus()
    self.signingSnapshot = initialSigning
    self.daemonStatus = initialDaemon
    self.helperState = Self.resolveState(signing: initialSigning, daemon: initialDaemon)
    if observeAppActivation {
      let observer = NotificationCenter.default.addObserver(
        forName: NSApplication.didBecomeActiveNotification,
        object: nil,
        queue: .main
      ) { [weak self] _ in
        Task { @MainActor [weak self] in
          await self?.refreshStatusAsync()
        }
      }
      activationObserver.store(observer)
    }
  }

  /// 销毁管理器时取消订阅应用激活通知避免悬垂回调。
  deinit {
    activationObserver.removeAll()
  }

  /// 计算当前实际生效的特权执行模式（仅在已签名、资源完备且助手已启用时走 XPC 通道）。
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
    !isBusy && signingSnapshot.isHelperRegistrationEligible && helperState != .active
  }

  /// 当前构建与状态是否允许执行注销卸载特权助手操作。
  public var canUninstallHelper: Bool {
    !isBusy && signingSnapshot.isHelperRegistrationEligible
      && (daemonStatus == .enabled || daemonStatus == .requiresApproval)
  }

  /// 同步刷新签名探测与守护进程状态（用于单元测试与轻量即刻更新）。
  public func refreshStatus() {
    applySnapshot(
      signing: codeSigningProbe.probeCurrentApp(),
      daemon: daemonController.currentStatus()
    )
  }

  /// 在后台线程执行代码签名与 SMAppService 状态探测，避免阻塞主线程界面渲染。
  public func refreshStatusAsync() async {
    guard !isBusy else { return }
    isBusy = true
    let probe = codeSigningProbe
    let controller = daemonController
    let result = await Task.detached(priority: .userInitiated) {
      (probe.probeCurrentApp(), controller.currentStatus())
    }.value
    applySnapshot(signing: result.0, daemon: result.1)
    isBusy = false
  }

  /// 同步注册特权 XPC LaunchDaemon 并在未签名构建或系统拒绝时安全保留 askpass 回退链路。
  @discardableResult
  public func registerHelper() -> Bool {
    let signing = codeSigningProbe.probeCurrentApp()
    applySnapshot(signing: signing, daemon: daemonController.currentStatus())
    guard signing.isHelperRegistrationEligible else {
      lastActionError = L10n.tr("settings.helper.error.unsignedNotEligible")
      return false
    }
    do {
      try daemonController.register()
      lastActionError = nil
      applySnapshot(signing: signing, daemon: daemonController.currentStatus())
      return true
    } catch {
      lastActionError = error.localizedDescription
      applySnapshot(signing: signing, daemon: daemonController.currentStatus())
      return false
    }
  }

  /// 在后台线程异步注册特权 XPC LaunchDaemon 并在执行期间锁定按钮交互状态。
  @discardableResult
  public func registerHelperAsync() async -> Bool {
    guard !isBusy else { return false }
    isBusy = true
    let probe = codeSigningProbe
    let controller = daemonController
    let outcome = await Task.detached(priority: .userInitiated) {
      () -> (AppCodeSigningSnapshot, PrivilegedDaemonServiceStatus, String?, Bool) in
      let signing = probe.probeCurrentApp()
      guard signing.isHelperRegistrationEligible else {
        return (signing, controller.currentStatus(), nil, false)
      }
      do {
        try controller.register()
        return (signing, controller.currentStatus(), nil, true)
      } catch {
        return (
          signing, controller.currentStatus(), error.localizedDescription, false
        )
      }
    }.value
    applySnapshot(signing: outcome.0, daemon: outcome.1)
    if !outcome.0.isHelperRegistrationEligible {
      lastActionError = L10n.tr("settings.helper.error.unsignedNotEligible")
    } else {
      lastActionError = outcome.2
    }
    isBusy = false
    return outcome.3
  }

  /// 同步注销已注册的特权 XPC LaunchDaemon 并刷新状态。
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

  /// 在后台线程异步注销特权 XPC LaunchDaemon 并在完成后刷新界面状态。
  @discardableResult
  public func unregisterHelperAsync() async -> Bool {
    guard !isBusy else { return false }
    isBusy = true
    let probe = codeSigningProbe
    let controller = daemonController
    let outcome = await Task.detached(priority: .userInitiated) {
      () -> (AppCodeSigningSnapshot, PrivilegedDaemonServiceStatus, String?, Bool) in
      do {
        try controller.unregister()
        return (probe.probeCurrentApp(), controller.currentStatus(), nil, true)
      } catch {
        return (
          probe.probeCurrentApp(), controller.currentStatus(), error.localizedDescription, false
        )
      }
    }.value
    applySnapshot(signing: outcome.0, daemon: outcome.1)
    lastActionError = outcome.2
    isBusy = false
    return outcome.3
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
    guard signing.hasEmbeddedHelperBinary else {
      return .unsignedFallback(reason: .missingEmbeddedHelperBinary)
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

  /// 在主线程原子更新代码签名、守护进程状态、高阶状态并在生效后清除历史错误信息。
  private func applySnapshot(
    signing: AppCodeSigningSnapshot,
    daemon: PrivilegedDaemonServiceStatus
  ) {
    signingSnapshot = signing
    daemonStatus = daemon
    helperState = Self.resolveState(signing: signing, daemon: daemon)
    if helperState == .active {
      lastActionError = nil
    }
  }
}
