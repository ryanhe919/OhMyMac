// 定义后台健康告警与废纸篓卸载残留联动的通知派发协议、原生 UNUserNotificationCenter 代理实现与无响应应用探测器。

import Foundation
import UserNotifications

/// 描述通过本地通知中心或测试双体派发出去的单条守护进程通知记录。
public struct PostedDaemonNotification: Equatable, Sendable {
  public let identifier: String
  public let categoryIdentifier: String
  public let title: String
  public let body: String
  public let subjectKey: String

  /// 初始化单条已派发的守护进程通知记录。
  public init(
    identifier: String,
    categoryIdentifier: String,
    title: String,
    body: String,
    subjectKey: String
  ) {
    self.identifier = identifier
    self.categoryIdentifier = categoryIdentifier
    self.title = title
    self.body = body
    self.subjectKey = subjectKey
  }
}

/// 抽象系统通知中心派发接口以便单元测试在无头 XCTest 环境下彻底隔离 `UNUserNotificationCenter`。
public protocol UserNotificationPosting: Sendable {
  /// 注册健康告警与废纸篓残留联动所需的交互通知分类与快捷按钮。
  func registerCategories()
  /// 按需向用户请求系统通知授权。
  func requestAuthorizationIfNeeded() async
  /// 为新增后台健康告警事件派发一条本地系统通知。
  func postHealthAlert(_ alert: HealthAlertEvent) async
  /// 为新发现的废纸篓 `.app` 卸载残留提议派发一条交互式本地通知。
  func postTrashLeftoverOffer(_ offer: TrashAppLeftoverOffer) async
}

/// 抽象底层 UNUserNotificationCenter 操作以便单元测试无需 `.app` 包即可完整验证真实通知构造逻辑。
protocol DaemonNotificationCenterBackend: Sendable {
  /// 注册交互式通知分类集合。
  func setNotificationCategories(_ categories: Set<UNNotificationCategory>)
  /// 向系统请求指定选项的通知授权。
  func requestAuthorization(options: UNAuthorizationOptions) async throws -> Bool
  /// 提交单条本地通知派发请求。
  func add(_ request: UNNotificationRequest) async throws
  /// 绑定通知中心前台呈现与动作响应代理。
  @MainActor func setDelegate(_ delegate: (any UNUserNotificationCenterDelegate)?)
}

/// 生产环境 `UNUserNotificationCenter` 实现，在 XCTest 运行环境下自动静默避免触发无头 CI 崩溃或弹窗。
public final class SystemUserNotificationPoster: UserNotificationPosting, Sendable {
  public static let trashLeftoversCategoryID = "OHMYMAC_TRASH_LEFTOVERS"  // 废纸篓残留通知分类标识
  public static let hungAppCategoryID = "OHMYMAC_HUNG_APP"  // 无响应应用通知分类标识
  public static let lowDiskCategoryID = "OHMYMAC_LOW_DISK"  // 低磁盘空间通知分类标识
  public static let trashOverflowCategoryID = "OHMYMAC_TRASH_OVERFLOW"  // 废纸篓超限通知分类标识
  public static let malwareThreatCategoryID = "OHMYMAC_MALWARE_THREAT"  // 实时恶意威胁通知分类标识
  public static let healthAlertCategoryID = "OHMYMAC_HEALTH_ALERT"  // 常规健康告警通知分类标识
  public static let cleanLeftoversActionID = "CLEAN_LEFTOVERS"  // 一键清理残留通知按钮标识
  public static let forceQuitActionID = "FORCE_QUIT"  // 强制退出无响应应用通知按钮标识
  public static let openWorkspaceActionID = "OPEN_WORKSPACE"  // 打开主工作区通知按钮标识
  public static let dismissActionID = "DISMISS"  // 忽略提醒通知按钮标识
  public static let defaultTapActionID = UNNotificationDefaultActionIdentifier  // 点击通知主体默认动作标识

  private let isRunningUnderTests: Bool
  private let isAppBundle: @Sendable () -> Bool
  private let centerBackend: (any DaemonNotificationCenterBackend)?

  /// 初始化系统通知派发器并自动识别当前是否运行于 XCTest 测试进程中。
  public convenience init(isRunningUnderTests: Bool? = nil) {
    self.init(
      isRunningUnderTests: isRunningUnderTests,
      isAppBundle: { Bundle.main.bundleURL.pathExtension == "app" },
      centerBackend: nil
    )
  }

  /// 供内部测试注入模拟通知中心后端与 `.app` 包上下文判定的构造器。
  init(
    isRunningUnderTests: Bool? = nil,
    isAppBundle: @escaping @Sendable () -> Bool,
    centerBackend: (any DaemonNotificationCenterBackend)?
  ) {
    self.isRunningUnderTests =
      isRunningUnderTests
      ?? (ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil)
    self.isAppBundle = isAppBundle
    self.centerBackend = centerBackend
  }

  /// 将健康告警类别映射为独立的系统交互通知分类标识。
  public static func categoryIdentifier(for kind: HealthAlertKind) -> String {
    switch kind {
    case .trashAppLeftovers: trashLeftoversCategoryID
    case .hungApplication: hungAppCategoryID
    case .lowDiskSpace: lowDiskCategoryID
    case .trashOverflow: trashOverflowCategoryID
    case .realtimeMalwareThreat: malwareThreatCategoryID
    case .sustainedMemoryPressure: healthAlertCategoryID
    }
  }

  /// 在非测试且合法 `.app` 包上下文中注册覆盖全部守护告警类别的交互式通知分类与快捷按钮。
  public func registerCategories() {
    guard !isRunningUnderTests, isAppBundle() else { return }
    let cleanAction = UNNotificationAction(
      identifier: Self.cleanLeftoversActionID,
      title: L10n.tr("daemon.notify.action.cleanLeftovers"),
      options: [.foreground]
    )
    let forceQuitAction = UNNotificationAction(
      identifier: Self.forceQuitActionID,
      title: L10n.tr("daemon.notify.action.forceQuit"),
      options: [.destructive]
    )
    let openAction = UNNotificationAction(
      identifier: Self.openWorkspaceActionID,
      title: L10n.tr("daemon.notify.action.openWorkspace"),
      options: [.foreground]
    )
    let dismissAction = UNNotificationAction(
      identifier: Self.dismissActionID,
      title: L10n.tr("daemon.notify.action.dismiss"),
      options: []
    )
    let categories: Set<UNNotificationCategory> = [
      UNNotificationCategory(
        identifier: Self.trashLeftoversCategoryID,
        actions: [cleanAction, dismissAction],
        intentIdentifiers: []
      ),
      UNNotificationCategory(
        identifier: Self.hungAppCategoryID,
        actions: [forceQuitAction, openAction, dismissAction],
        intentIdentifiers: []
      ),
      UNNotificationCategory(
        identifier: Self.lowDiskCategoryID,
        actions: [openAction, dismissAction],
        intentIdentifiers: []
      ),
      UNNotificationCategory(
        identifier: Self.trashOverflowCategoryID,
        actions: [openAction, dismissAction],
        intentIdentifiers: []
      ),
      UNNotificationCategory(
        identifier: Self.malwareThreatCategoryID,
        actions: [openAction, dismissAction],
        intentIdentifiers: []
      ),
      UNNotificationCategory(
        identifier: Self.healthAlertCategoryID,
        actions: [openAction, dismissAction],
        intentIdentifiers: []
      ),
      SystemAppUpdateNotificationPoster.makeReadyNotificationCategory(),
    ]
    if let centerBackend {
      centerBackend.setNotificationCategories(categories)
    } else {
      UNUserNotificationCenter.current().setNotificationCategories(categories)
    }
  }

  /// 在非测试且具备合法 `.app` 包上下文时向系统请求通知权限。
  public func requestAuthorizationIfNeeded() async {
    guard !isRunningUnderTests, isAppBundle() else { return }
    if let centerBackend {
      _ = try? await centerBackend.requestAuthorization(options: [.alert, .sound])
    } else {
      _ = try? await UNUserNotificationCenter.current().requestAuthorization(options: [
        .alert, .sound,
      ])
    }
  }

  /// 将单条健康告警事件以本地化文案和对应交互分类投递至系统通知中心。
  public func postHealthAlert(_ alert: HealthAlertEvent) async {
    guard !isRunningUnderTests, isAppBundle() else { return }
    let content = UNMutableNotificationContent()
    content.title = alert.localizedTitle
    content.body = alert.localizedDetail
    content.sound = .default
    content.categoryIdentifier = Self.categoryIdentifier(for: alert.kind)
    content.userInfo = [
      "alertID": alert.id,
      "kind": alert.kind.rawValue,
      "subjectKey": alert.subjectKey,
      "targetSection": alert.targetSection,
    ]
    let request = UNNotificationRequest(identifier: alert.id, content: content, trigger: nil)
    if let centerBackend {
      try? await centerBackend.add(request)
    } else {
      try? await UNUserNotificationCenter.current().add(request)
    }
  }

  /// 将单条废纸篓 `.app` 卸载残留提议投递至系统通知中心。
  public func postTrashLeftoverOffer(_ offer: TrashAppLeftoverOffer) async {
    guard !isRunningUnderTests, isAppBundle() else { return }
    let content = UNMutableNotificationContent()
    content.title = L10n.tr("daemon.notify.trashOffer.title", offer.appName)
    let sizeText = ByteCountFormatter.string(
      fromByteCount: Int64(clamping: offer.totalLeftoverBytes),
      countStyle: .file
    )
    content.body = L10n.tr(
      "daemon.notify.trashOffer.body",
      Int64(offer.leftoverPaths.count),
      sizeText
    )
    content.sound = .default
    content.categoryIdentifier = Self.trashLeftoversCategoryID
    content.userInfo = [
      "offerID": offer.id,
      "appName": offer.appName,
      "targetSection": AppNavigationTarget.applications.rawValue,
    ]
    let request = UNNotificationRequest(identifier: offer.id, content: content, trigger: nil)
    if let centerBackend {
      try? await centerBackend.add(request)
    } else {
      try? await UNUserNotificationCenter.current().add(request)
    }
  }
}

/// 承接 `UNUserNotificationCenter` 前台横幅展示与交互动作点击回调的安全代理类。
public final class DaemonNotificationCenterDelegate: NSObject, UNUserNotificationCenterDelegate,
  @unchecked Sendable
{
  public typealias ResponseHandler = @MainActor @Sendable (String, [String: String]) async -> Void

  private let responseHandler: ResponseHandler

  /// 使用主线程异步交互动作处理闭包初始化系统通知中心代理。
  public init(responseHandler: @escaping ResponseHandler) {
    self.responseHandler = responseHandler
    super.init()
  }

  /// 仅在非 XCTest 且运行于合法 `.app` 包上下文时安装系统通知代理，避免无头测试崩溃。
  @MainActor
  public static func installIfAllowed(
    responseHandler: @escaping ResponseHandler,
    isRunningUnderTests: Bool? = nil
  ) -> DaemonNotificationCenterDelegate? {
    installIfAllowed(
      responseHandler: responseHandler,
      isRunningUnderTests: isRunningUnderTests,
      isAppBundle: { Bundle.main.bundleURL.pathExtension == "app" },
      centerBackend: nil
    )
  }

  /// 供内部测试注入模拟通知中心后端与 `.app` 判定的代理安装入口。
  @MainActor
  static func installIfAllowed(
    responseHandler: @escaping ResponseHandler,
    isRunningUnderTests: Bool?,
    isAppBundle: () -> Bool,
    centerBackend: (any DaemonNotificationCenterBackend)?
  ) -> DaemonNotificationCenterDelegate? {
    let underTests =
      isRunningUnderTests
      ?? (ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil)
    guard !underTests, isAppBundle() else { return nil }
    let delegate = DaemonNotificationCenterDelegate(responseHandler: responseHandler)
    if let centerBackend {
      centerBackend.setDelegate(delegate)
    } else {
      UNUserNotificationCenter.current().delegate = delegate
    }
    return delegate
  }

  /// 返回前台收到系统健康告警或残留通知时的默认呈现选项集合。
  static func foregroundPresentationOptions() -> UNNotificationPresentationOptions {
    [.banner, .list, .sound]
  }

  /// 确保应用位于前台时系统健康告警与残留通知仍以横幅与提示音展示。
  public func userNotificationCenter(
    _ center: UNUserNotificationCenter,
    willPresent notification: UNNotification,
    withCompletionHandler completionHandler:
      @escaping @Sendable (UNNotificationPresentationOptions) -> Void
  ) {
    completionHandler(Self.foregroundPresentationOptions())
  }

  /// 提取用户点击的通知动作标识与字符串载荷并安全派发至主线程守护协调器路由。
  public func userNotificationCenter(
    _ center: UNUserNotificationCenter,
    didReceive response: UNNotificationResponse,
    withCompletionHandler completionHandler: @escaping @Sendable () -> Void
  ) {
    dispatchResponse(
      actionIdentifier: response.actionIdentifier,
      rawUserInfo: response.notification.request.content.userInfo,
      completionHandler: completionHandler
    )
  }

  /// 过滤通知载荷中的字符串键值并异步派发至主线程响应处理器，供系统回调与单测复用。
  func dispatchResponse(
    actionIdentifier: String,
    rawUserInfo: [AnyHashable: Any],
    completionHandler: @escaping @Sendable () -> Void
  ) {
    var stringUserInfo: [String: String] = [:]
    for (key, value) in rawUserInfo {
      if let keyStr = key as? String, let valStr = value as? String {
        stringUserInfo[keyStr] = valStr
      }
    }
    let handler = responseHandler
    let payload = stringUserInfo
    Task { @MainActor in
      await handler(actionIdentifier, payload)
      completionHandler()
    }
  }
}

/// 供单元测试与安全测试使用的线程安全内存态通知记录双体，绝不触碰宿主机通知中心。
public final class InMemoryUserNotificationPoster: UserNotificationPosting, @unchecked Sendable {
  private let lock = NSLock()
  private var didRegister = false
  private var didRequestAuth = false
  private var notifications: [PostedDaemonNotification] = []

  /// 初始化空的内存通知捕获双体。
  public init() {}

  /// 记录分类注册调用状态。
  public func registerCategories() {
    lock.withLock { didRegister = true }
  }

  /// 记录通知权限请求调用状态。
  public func requestAuthorizationIfNeeded() async {
    lock.withLock { didRequestAuth = true }
  }

  /// 将健康告警以独立交互分类与本地化文案写入内存记录集合。
  public func postHealthAlert(_ alert: HealthAlertEvent) async {
    let category = SystemUserNotificationPoster.categoryIdentifier(for: alert.kind)
    let entry = PostedDaemonNotification(
      identifier: alert.id,
      categoryIdentifier: category,
      title: alert.localizedTitle,
      body: alert.localizedDetail,
      subjectKey: alert.subjectKey
    )
    lock.withLock { notifications.append(entry) }
  }

  /// 将废纸篓应用残留提议写入内存记录集合。
  public func postTrashLeftoverOffer(_ offer: TrashAppLeftoverOffer) async {
    let sizeText = ByteCountFormatter.string(
      fromByteCount: Int64(clamping: offer.totalLeftoverBytes),
      countStyle: .file
    )
    let entry = PostedDaemonNotification(
      identifier: offer.id,
      categoryIdentifier: SystemUserNotificationPoster.trashLeftoversCategoryID,
      title: L10n.tr("daemon.notify.trashOffer.title", offer.appName),
      body: L10n.tr("daemon.notify.trashOffer.body", Int64(offer.leftoverPaths.count), sizeText),
      subjectKey: offer.trashedAppPath
    )
    lock.withLock { notifications.append(entry) }
  }

  /// 读取当前累计捕获的全部本地通知列表。
  public func postedNotifications() -> [PostedDaemonNotification] {
    lock.withLock { notifications }
  }

  /// 返回是否已注册通知分类及是否请求过授权的二元组。
  public func recordedSetupFlags() -> (registered: Bool, requestedAuth: Bool) {
    lock.withLock { (didRegister, didRequestAuth) }
  }
}

/// 抽象无响应应用探测器接口以便单元测试确定性注入卡死进程样本。
public protocol HungApplicationDetecting: Sendable {
  /// 在主线程检测当前疑似无响应的前台或常规桌面应用列表。
  @MainActor func detectHungApplications() -> [HungAppCandidate]
}

/// 接入 `MacOSHostServices.runningApplicationProcessOverlays()` 的真实无响应桌面应用探测器（测试环境默认隔离）。
public struct DefaultHungApplicationDetector: HungApplicationDetecting, Sendable {
  public typealias OverlayProvider = @MainActor @Sendable () -> [UInt32: RunningAppProcessOverlay]

  private let isRunningUnderTests: Bool
  private let selfPID: UInt32
  private let overlayProvider: OverlayProvider?

  /// 初始化无响应应用探测器，支持在单元测试中注入确定性进程覆盖表以验证过滤逻辑。
  public init(
    isRunningUnderTests: Bool? = nil,
    selfPID: UInt32 = UInt32(max(0, ProcessInfo.processInfo.processIdentifier)),
    overlayProvider: OverlayProvider? = nil
  ) {
    self.isRunningUnderTests =
      isRunningUnderTests
      ?? (ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil)
    self.selfPID = selfPID
    self.overlayProvider = overlayProvider
  }

  /// 过滤并返回当前常规桌面 GUI 应用中无响应且非自身进程的候选列表。
  @MainActor
  public func detectHungApplications() -> [HungAppCandidate] {
    let overlays: [UInt32: RunningAppProcessOverlay]
    if let overlayProvider {
      overlays = overlayProvider()
    } else if isRunningUnderTests {
      return []
    } else {
      overlays = MacOSHostServices.runningApplicationProcessOverlays()
    }

    return overlays.values
      .filter { overlay in
        guard overlay.isRegularGuiApp, overlay.isUnresponsive,
          overlay.pid > 0, overlay.pid != selfPID
        else { return false }
        let name = overlay.localizedName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return !name.isEmpty
      }
      .sorted { $0.pid < $1.pid }
      .compactMap { overlay in
        let name = overlay.localizedName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard !name.isEmpty else { return nil }
        return HungAppCandidate(pid: overlay.pid, name: name, bundleID: overlay.bundleID)
      }
  }
}
