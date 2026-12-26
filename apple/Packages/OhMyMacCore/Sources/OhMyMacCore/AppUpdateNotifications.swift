// 定义应用自身更新就绪与重启生效后的系统通知派发协议、生产实现及测试隔离双体。

import Foundation
import UserNotifications

/// 集中维护应用自更新交互通知的分类标识、按钮标识与载荷键名常量。
public enum AppUpdateNotificationConstants {
  public static let readyCategoryID = "OHMYMAC_APP_UPDATE_READY"  // 应用更新已就绪交互通知分类标识
  public static let installActionID = "INSTALL_APP_UPDATE"  // 立即关闭替换并重启通知按钮标识
  public static let openSheetActionID = "OPEN_APP_UPDATE"  // 查看软件更新详情通知按钮标识
  public static let eventUserInfoKey = "appUpdateEvent"  // 通知载荷中标识自更新事件类型的键名
  public static let versionUserInfoKey = "appUpdateVersion"  // 通知载荷中记录目标版本号的键名
  public static let readyEventValue = "ready"  // 新版本下载并校验就绪的事件值
  public static let installedEventValue = "installed"  // 重启后新版本替换生效的事件值
}

/// 描述由应用更新通知派发器发出的单条系统通知快照。
public struct PostedAppUpdateNotification: Equatable, Sendable {
  public let identifier: String
  public let categoryIdentifier: String
  public let title: String
  public let body: String
  public let version: String
  public let event: String

  /// 初始化单条已派发的应用更新通知记录。
  public init(
    identifier: String,
    categoryIdentifier: String,
    title: String,
    body: String,
    version: String,
    event: String
  ) {
    self.identifier = identifier
    self.categoryIdentifier = categoryIdentifier
    self.title = title
    self.body = body
    self.version = version
    self.event = event
  }
}

/// 抽象应用自更新系统通知派发能力以便单元测试在无头环境下完全隔离通知中心。
public protocol AppUpdateNotificationPosting: Sendable {
  /// 在新版本下载、校验并完成安装准备后派发提醒通知。
  func postUpdateReady(release: UpdateReleaseInfo, canAutoInstall: Bool) async
  /// 在应用替换并成功重启进入新版本后派发更新完成提示通知。
  func postUpdateInstalled(version: SemanticVersion) async
}

/// 生产环境应用更新通知派发器，在测试进程或非应用包上下文下自动静默。
public final class SystemAppUpdateNotificationPoster: AppUpdateNotificationPosting, Sendable {
  private let isRunningUnderTests: Bool

  /// 初始化生产环境应用更新通知派发器并自动探测测试上下文。
  public init(isRunningUnderTests: Bool? = nil) {
    self.isRunningUnderTests =
      isRunningUnderTests
      ?? (ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil)
  }

  /// 构造应用更新就绪交互通知分类以便与系统通知中心统一注册。
  public static func makeReadyNotificationCategory() -> UNNotificationCategory {
    let installAction = UNNotificationAction(
      identifier: AppUpdateNotificationConstants.installActionID,
      title: L10n.tr("updater.notify.action.installAndRestart"),
      options: [.foreground]
    )
    let openAction = UNNotificationAction(
      identifier: AppUpdateNotificationConstants.openSheetActionID,
      title: L10n.tr("updater.notify.action.viewDetails"),
      options: [.foreground]
    )
    let dismissAction = UNNotificationAction(
      identifier: SystemUserNotificationPoster.dismissActionID,
      title: L10n.tr("common.later"),
      options: []
    )
    return UNNotificationCategory(
      identifier: AppUpdateNotificationConstants.readyCategoryID,
      actions: [installAction, openAction, dismissAction],
      intentIdentifiers: []
    )
  }

  /// 在下载与校验就绪后向系统通知中心投递带快捷重启操作按钮的提醒通知。
  public func postUpdateReady(release: UpdateReleaseInfo, canAutoInstall: Bool) async {
    guard !isRunningUnderTests, Bundle.main.bundleURL.pathExtension == "app" else { return }
    let center = UNUserNotificationCenter.current()
    _ = try? await center.requestAuthorization(options: [.alert, .sound])

    let content = UNMutableNotificationContent()
    content.title = L10n.tr("updater.notify.ready.title", release.version.description)
    content.body =
      canAutoInstall
      ? L10n.tr("updater.notify.ready.bodyAuto")
      : L10n.tr("updater.notify.ready.bodyManual")
    content.sound = .default
    if canAutoInstall {
      content.categoryIdentifier = AppUpdateNotificationConstants.readyCategoryID
    }
    content.userInfo = [
      AppUpdateNotificationConstants.eventUserInfoKey:
        AppUpdateNotificationConstants.readyEventValue,
      AppUpdateNotificationConstants.versionUserInfoKey: release.version.description,
    ]

    let identifier = "ohmymac.app.update.ready.\(release.version.description)"
    let request = UNNotificationRequest(identifier: identifier, content: content, trigger: nil)
    try? await center.add(request)
  }

  /// 在新版本完成替换并重启后向系统通知中心投递升级成功提醒通知。
  public func postUpdateInstalled(version: SemanticVersion) async {
    guard !isRunningUnderTests, Bundle.main.bundleURL.pathExtension == "app" else { return }
    let center = UNUserNotificationCenter.current()
    _ = try? await center.requestAuthorization(options: [.alert, .sound])

    let content = UNMutableNotificationContent()
    content.title = L10n.tr("updater.notify.installed.title", version.description)
    content.body = L10n.tr("updater.notify.installed.body", version.description)
    content.sound = .default
    content.userInfo = [
      AppUpdateNotificationConstants.eventUserInfoKey:
        AppUpdateNotificationConstants.installedEventValue,
      AppUpdateNotificationConstants.versionUserInfoKey: version.description,
    ]

    let identifier = "ohmymac.app.update.installed.\(version.description)"
    let request = UNNotificationRequest(identifier: identifier, content: content, trigger: nil)
    try? await center.add(request)
  }
}

/// 供单元测试与安全测试捕获自更新通知记录的线程安全内存双体。
public final class InMemoryAppUpdateNotificationPoster: AppUpdateNotificationPosting,
  @unchecked Sendable
{
  private let lock = NSLock()
  private var records: [PostedAppUpdateNotification] = []

  /// 初始化空的内存应用更新通知捕获双体。
  public init() {}

  /// 记录新版本下载就绪通知内容至内存集合。
  public func postUpdateReady(release: UpdateReleaseInfo, canAutoInstall: Bool) async {
    let record = PostedAppUpdateNotification(
      identifier: "ohmymac.app.update.ready.\(release.version.description)",
      categoryIdentifier: canAutoInstall ? AppUpdateNotificationConstants.readyCategoryID : "",
      title: L10n.tr("updater.notify.ready.title", release.version.description),
      body: canAutoInstall
        ? L10n.tr("updater.notify.ready.bodyAuto")
        : L10n.tr("updater.notify.ready.bodyManual"),
      version: release.version.description,
      event: AppUpdateNotificationConstants.readyEventValue
    )
    lock.withLock { records.append(record) }
  }

  /// 记录重启生效完成通知内容至内存集合。
  public func postUpdateInstalled(version: SemanticVersion) async {
    let record = PostedAppUpdateNotification(
      identifier: "ohmymac.app.update.installed.\(version.description)",
      categoryIdentifier: "",
      title: L10n.tr("updater.notify.installed.title", version.description),
      body: L10n.tr("updater.notify.installed.body", version.description),
      version: version.description,
      event: AppUpdateNotificationConstants.installedEventValue
    )
    lock.withLock { records.append(record) }
  }

  /// 返回按派发顺序收集的全部应用更新通知记录。
  public func postedNotifications() -> [PostedAppUpdateNotification] {
    lock.withLock { records }
  }
}
