// 管理菜单栏常驻伴侣开关、关闭主窗口后台保活策略、开机自启服务桥接与跨窗口强类型分区跳转通知。

import Foundation
import Observation
import ServiceManagement

/// 标识菜单栏伴侣可向主窗口投递的强类型工作区跳转目标。
public enum AppNavigationTarget: String, CaseIterable, Sendable, Equatable, Hashable, Codable {
  case smartCare = "smart_care"
  case deepCleanup = "deep_cleanup"
  case spaceLens = "space_lens"
  case protection = "protection"
  case privacy = "privacy"
  case performance = "performance"
  case browserCare = "browser_care"
  case clutter = "clutter"
  case applications = "applications"
  case aiAssistant = "ai_assistant"

  /// 从通知载荷中的字符串路由标识解析强类型跳转目标。
  public init?(rawTarget: String) {
    let normalized = rawTarget.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    self.init(rawValue: normalized)
  }
}

/// 表示 macOS 开机自启（SMAppService）的当前注册与系统审批状态。
public enum LaunchAtLoginStatus: String, Sendable, Equatable, CaseIterable, Codable {
  case enabled
  case disabled
  case requiresApproval
  case notFound
  case unavailable

  /// 当前是否已处于有效开机自启状态。
  public var isEnabled: Bool { self == .enabled }

  /// 返回开机自启状态面向用户展示的本地化短标签。
  public var displayName: String {
    switch self {
    case .enabled: return L10n.tr("menubar.settings.loginStatus.enabled")
    case .disabled: return L10n.tr("menubar.settings.loginStatus.disabled")
    case .requiresApproval: return L10n.tr("menubar.settings.loginStatus.requiresApproval")
    case .notFound: return L10n.tr("menubar.settings.loginStatus.notFound")
    case .unavailable: return L10n.tr("menubar.settings.loginStatus.unavailable")
    }
  }
}

/// 抽象系统开机自启控制器协议以便在单元测试中安全替换 SMAppService.mainApp。
public protocol LaunchAtLoginControlling: Sendable {
  /// 查询当前主应用在系统登录项服务中的注册状态。
  func currentStatus() -> LaunchAtLoginStatus
  /// 向 macOS 注册主应用开机自启。
  func register() throws
  /// 从 macOS 注销主应用开机自启。
  func unregister() throws
  /// 在系统设置中打开“登录项与扩展”面板以便用户批准受限启动项。
  @MainActor func openLoginItemsSettings()
}

/// 基于 ServiceManagement.SMAppService.mainApp 的生产级开机自启控制器。
public struct SMAppServiceLaunchAtLoginController: LaunchAtLoginControlling, Sendable {
  private static let loginItemsSettingsURLString =  // 系统设置登录项面板深度链接地址
    "x-apple.systempreferences:com.apple.LoginItems-Settings.extension"

  private let statusProvider: @Sendable () -> SMAppService.Status
  private let registerAction: @Sendable () throws -> Void
  private let unregisterAction: @Sendable () throws -> Void
  private let openURLAction: @MainActor @Sendable (URL) -> Bool

  /// 初始化基于系统 SMAppService 的开机自启控制器。
  public init() {
    self.init(
      statusProvider: { SMAppService.mainApp.status },
      registerAction: { try SMAppService.mainApp.register() },
      unregisterAction: { try SMAppService.mainApp.unregister() },
      openURLAction: { MacOSHostServices.openExternalURL($0) }
    )
  }

  /// 供内部测试注入无副作用 SMAppService 闭包的开机自启控制器构造器。
  init(
    statusProvider: @escaping @Sendable () -> SMAppService.Status,
    registerAction: @escaping @Sendable () throws -> Void,
    unregisterAction: @escaping @Sendable () throws -> Void,
    openURLAction: @escaping @MainActor @Sendable (URL) -> Bool
  ) {
    self.statusProvider = statusProvider
    self.registerAction = registerAction
    self.unregisterAction = unregisterAction
    self.openURLAction = openURLAction
  }

  /// 查询当前主应用在 SMAppService 中的实时注册状态。
  public func currentStatus() -> LaunchAtLoginStatus {
    Self.mapServiceStatus(statusProvider())
  }

  /// 调用 SMAppService.mainApp.register() 启用开机自启。
  public func register() throws {
    try registerAction()
  }

  /// 调用 SMAppService.mainApp.unregister() 关闭开机自启。
  public func unregister() throws {
    try unregisterAction()
  }

  /// 打开 macOS 系统设置中的“登录项与扩展”审批页面。
  @MainActor
  public func openLoginItemsSettings() {
    guard let url = URL(string: Self.loginItemsSettingsURLString) else { return }
    _ = openURLAction(url)
  }

  /// 将 ServiceManagement 原生状态映射为可测试的领域枚举值。
  static func mapServiceStatus(_ status: SMAppService.Status) -> LaunchAtLoginStatus {
    switch status {
    case .enabled:
      return .enabled
    case .notRegistered:
      return .disabled
    case .requiresApproval:
      return .requiresApproval
    case .notFound:
      return .notFound
    @unknown default:
      return .unavailable
    }
  }
}

/// 集中管理菜单栏伴侣开关、后台常驻行为、开机自启状态与主窗口跳转路由的可观测偏好存储。
@Observable
@MainActor
public final class MenuBarPreferences {
  public static let companionEnabledKey =  // 菜单栏常驻伴侣显隐开关持久化键
    "dev.ohmymac.menubar.companionEnabled.v1"
  public static let keepRunningKey =  // 关闭主窗口后后台常驻开关持久化键
    "dev.ohmymac.menubar.keepRunningWhenClosed.v1"
  public static let navigateToSectionNotification = Notification.Name(  // 菜单栏伴侣跳转主窗口指定功能分区的通知名称
    "dev.ohmymac.menubar.navigateToSection"
  )
  public static let sectionUserInfoKey = "section"  // 跳转通知载荷中目标分区标识对应的字典键名

  public var isMenuBarCompanionEnabled: Bool {
    didSet {
      userDefaults.set(isMenuBarCompanionEnabled, forKey: Self.companionEnabledKey)
      if oldValue != isMenuBarCompanionEnabled {
        onCompanionEnabledChanged?(isMenuBarCompanionEnabled)
      }
    }
  }

  public var keepRunningWhenMainWindowClosed: Bool {
    didSet {
      userDefaults.set(keepRunningWhenMainWindowClosed, forKey: Self.keepRunningKey)
    }
  }

  public var onCompanionEnabledChanged: (@MainActor (Bool) -> Void)?
  public private(set) var launchAtLoginStatus: LaunchAtLoginStatus
  public private(set) var lastLaunchAtLoginError: String?
  private var pendingNavigationTarget: AppNavigationTarget?
  private var pendingScreenCleaningSheet = false

  private let userDefaults: UserDefaults
  private let launchAtLoginController: any LaunchAtLoginControlling

  /// 使用可注入 UserDefaults 与开机自启控制器初始化菜单栏偏好存储。
  public init(
    userDefaults: UserDefaults = .standard,
    launchAtLoginController: any LaunchAtLoginControlling = SMAppServiceLaunchAtLoginController()
  ) {
    self.userDefaults = userDefaults
    self.launchAtLoginController = launchAtLoginController
    self.isMenuBarCompanionEnabled =
      userDefaults.object(forKey: Self.companionEnabledKey) as? Bool ?? true
    self.keepRunningWhenMainWindowClosed =
      userDefaults.object(forKey: Self.keepRunningKey) as? Bool ?? true
    self.launchAtLoginStatus = launchAtLoginController.currentStatus()
  }

  /// 当前开机自启是否处于生效状态。
  public var isLaunchAtLoginEnabled: Bool { launchAtLoginStatus.isEnabled }

  /// 判断关闭最后一个主窗口后应用是否应继续在菜单栏常驻运行。
  public var shouldKeepRunningInBackground: Bool {
    isMenuBarCompanionEnabled && keepRunningWhenMainWindowClosed
  }

  /// 从底层系统服务重新读取最新的开机自启注册状态并在已生效时清除历史错误提示。
  public func refreshLaunchAtLoginStatus() {
    let latest = launchAtLoginController.currentStatus()
    launchAtLoginStatus = latest
    if latest == .enabled {
      lastLaunchAtLoginError = nil
    }
  }

  /// 切换开机自启注册状态并在底层抛错时回滚至真实系统状态且记录错误说明。
  @discardableResult
  public func setLaunchAtLoginEnabled(_ enabled: Bool) -> Bool {
    do {
      if enabled {
        try launchAtLoginController.register()
      } else {
        try launchAtLoginController.unregister()
      }
      lastLaunchAtLoginError = nil
      launchAtLoginStatus = launchAtLoginController.currentStatus()
      return true
    } catch {
      lastLaunchAtLoginError = error.localizedDescription
      launchAtLoginStatus = launchAtLoginController.currentStatus()
      return false
    }
  }

  /// 打开系统设置中的“登录项与扩展”面板以便处理需审批状态。
  public func openLoginItemsSettings() {
    launchAtLoginController.openLoginItemsSettings()
  }

  /// 记录待投递给新打开主窗口的强类型目标工作区并立即广播跳转通知。
  public func postNavigationRequest(target: AppNavigationTarget) {
    pendingNavigationTarget = target
    NotificationCenter.default.post(
      name: Self.navigateToSectionNotification,
      object: nil,
      userInfo: [Self.sectionUserInfoKey: target.rawValue]
    )
  }

  /// 消费并清空此前暂存的待跳转目标工作区（用于主窗口重新创建后补发路由）。
  public func consumePendingNavigationTarget() -> AppNavigationTarget? {
    let target = pendingNavigationTarget
    pendingNavigationTarget = nil
    return target
  }

  /// 登记在主窗口可见后立即展示屏幕清洁模式启动面板的请求标记。
  public func markPendingScreenCleaningSheet() {
    pendingScreenCleaningSheet = true
  }

  /// 消费并返回是否存在尚未展示的屏幕清洁模式面板请求。
  public func consumePendingScreenCleaningSheet() -> Bool {
    let pending = pendingScreenCleaningSheet
    pendingScreenCleaningSheet = false
    return pending
  }
}
