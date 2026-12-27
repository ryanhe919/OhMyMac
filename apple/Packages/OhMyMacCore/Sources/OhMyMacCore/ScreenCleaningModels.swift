// 定义屏幕清洁模式的时长预设、权限状态、会话快照、结束原因与宿主抽象协议。

import CoreGraphics
import Foundation

/// 屏幕清洁模式支持的倒计时预设时长选项。
public enum ScreenCleaningDurationPreset: Int, CaseIterable, Identifiable, Codable, Sendable {
  case oneMinute = 60
  case twoMinutes = 120
  case fiveMinutes = 300

  public static let defaultPreset: Self = .twoMinutes  // 屏幕清洁模式默认倒计时预设

  public var id: Int { rawValue }

  public var durationSecs: Int { rawValue }

  public var displayName: String {
    switch self {
    case .oneMinute:
      return L10n.tr("screenCleaning.duration.oneMinute")
    case .twoMinutes:
      return L10n.tr("screenCleaning.duration.twoMinutes")
    case .fiveMinutes:
      return L10n.tr("screenCleaning.duration.fiveMinutes")
    }
  }
}

/// 封装辅助功能与输入监控两项系统权限的当前授权状态及系统设置深链。
public struct ScreenCleaningPermissionStatus: Equatable, Sendable {
  public static let accessibilitySettingsURL = URL(  // 系统设置辅助功能权限深链地址
    string:
      "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_Accessibility"
  )
  public static let accessibilityLegacySettingsURL = URL(  // 旧版系统偏好辅助功能权限深链地址
    string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
  )
  public static let inputMonitoringSettingsURL = URL(  // 系统设置输入监控权限深链地址
    string:
      "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_ListenEvent"
  )
  public static let inputMonitoringLegacySettingsURL = URL(  // 旧版系统偏好输入监控权限深链地址
    string: "x-apple.systempreferences:com.apple.preference.security?Privacy_ListenEvent"
  )

  public let accessibilityGranted: Bool
  public let inputMonitoringGranted: Bool

  /// 使用辅助功能与输入监控授权结果初始化权限状态快照。
  public init(accessibilityGranted: Bool, inputMonitoringGranted: Bool) {
    self.accessibilityGranted = accessibilityGranted
    self.inputMonitoringGranted = inputMonitoringGranted
  }

  public var canInterceptInput: Bool {
    accessibilityGranted && inputMonitoringGranted
  }
}

/// 表示屏幕清洁会话终止或提前解锁的具体原因。
public enum ScreenCleaningEndReason: Equatable, Sendable {
  case countdownExpired
  case holdEscapeUnlocked
  case failsafeTriggered
  case tapDisabledBySystem
  case manualCancelled
  case permissionDenied

  public var localizedDescription: String {
    switch self {
    case .countdownExpired:
      return L10n.tr("screenCleaning.endReason.countdownExpired")
    case .holdEscapeUnlocked:
      return L10n.tr("screenCleaning.endReason.holdEscapeUnlocked")
    case .failsafeTriggered:
      return L10n.tr("screenCleaning.endReason.failsafeTriggered")
    case .tapDisabledBySystem:
      return L10n.tr("screenCleaning.endReason.tapDisabledBySystem")
    case .manualCancelled:
      return L10n.tr("screenCleaning.endReason.manualCancelled")
    case .permissionDenied:
      return L10n.tr("screenCleaning.endReason.permissionDenied")
    }
  }
}

/// 描述屏幕清洁模式激活期间用于驱动蒙层与状态栏展示的实时会话快照。
public struct ScreenCleaningSessionSnapshot: Equatable, Sendable {
  public let durationSecs: Int
  public let remainingSecs: Int
  public let escapeHoldProgress: Double
  public let displayCount: Int
  public let isEventTapActive: Bool

  /// 创建屏幕清洁实时会话状态快照并对倒计时与进度值执行安全范围钳制。
  public init(
    durationSecs: Int,
    remainingSecs: Int,
    escapeHoldProgress: Double,
    displayCount: Int,
    isEventTapActive: Bool
  ) {
    self.durationSecs = max(1, durationSecs)
    self.remainingSecs = max(0, min(self.durationSecs, remainingSecs))
    self.escapeHoldProgress = max(0.0, min(1.0, escapeHoldProgress))
    self.displayCount = max(1, displayCount)
    self.isEventTapActive = isEventTapActive
  }

  public var formattedRemainingTime: String {
    let clamped = max(0, remainingSecs)
    let minutes = clamped / 60
    let seconds = clamped % 60
    return String(format: "%02d:%02d", minutes, seconds)
  }

  public var escapeHoldPercent: Int {
    Int((escapeHoldProgress * 100.0).rounded())
  }
}

/// 表达屏幕清洁协调器生命周期的确定性有限状态机状态。
public enum ScreenCleaningState: Equatable, Sendable {
  case idle
  case permissionRequired(ScreenCleaningPermissionStatus)
  case active(ScreenCleaningSessionSnapshot)
  case completed(ScreenCleaningEndReason)
}

/// 屏幕清洁输入拦截与会话启动过程中可能抛出的结构化错误类型。
public enum ScreenCleaningError: Error, LocalizedError, Equatable, Sendable {
  case permissionDenied
  case eventTapCreationFailed
  case alreadyActive

  public var errorDescription: String? {
    switch self {
    case .permissionDenied:
      return L10n.tr("screenCleaning.error.permissionDenied")
    case .eventTapCreationFailed:
      return L10n.tr("screenCleaning.error.eventTapCreationFailed")
    case .alreadyActive:
      return L10n.tr("screenCleaning.error.alreadyActive")
    }
  }
}

/// 描述单块已连接物理或虚拟显示器的标识、名称与屏幕边界几何信息。
public struct ScreenCleaningDisplayDescriptor: Identifiable, Equatable, Sendable {
  public let id: UInt32
  public let name: String
  public let frame: CGRect

  /// 初始化已连接显示器的唯一编号、显示名称与全局边界区域。
  public init(id: UInt32, name: String, frame: CGRect) {
    self.id = id
    self.name = name
    self.frame = frame
  }
}

/// 抽象屏幕清洁模式所需的辅助功能与输入监控权限探测及系统设置跳转服务。
public protocol ScreenCleaningPermissionChecking: Sendable {
  /// 无弹窗探查当前辅助功能与输入监控授权状态。
  func currentStatus() -> ScreenCleaningPermissionStatus

  /// 在用户主动操作时触发系统辅助功能权限引导提示。
  func requestAccessibilityPermission()

  /// 在用户主动操作时请求系统输入监控权限并返回当前授权结果。
  @discardableResult
  func requestInputMonitoringPermission() -> Bool

  /// 打开系统设置的隐私与安全性辅助功能面板。
  @MainActor
  func openAccessibilitySettings()

  /// 打开系统设置的隐私与安全性输入监控面板。
  @MainActor
  func openInputMonitoringSettings()
}

/// 抽象多显示器列表枚举与热插拔参数变更监听能力。
@MainActor
public protocol ScreenCleaningDisplayProviding: AnyObject {
  /// 返回当前全部已连接显示器的描述符列表。
  func currentDisplays() -> [ScreenCleaningDisplayDescriptor]

  /// 注册显示器配置热插拔变更观察者并返回可注销令牌。
  func observeDisplayChanges(_ handler: @escaping @MainActor () -> Void) -> AnyObject

  /// 注销先前注册的显示器热插拔观察者令牌。
  func stopObserving(_ token: AnyObject)
}

/// 抽象系统休眠、锁屏与会话切换中断事件监听协议，确保意外锁屏前立即释放输入锁。
@MainActor
public protocol ScreenCleaningSystemLifecycleObserving: AnyObject {
  /// 订阅系统休眠、会话切出与屏幕锁定通知并在触发时调用中断回调。
  func observeSystemInterruptions(_ handler: @escaping @MainActor () -> Void) -> [AnyObject]

  /// 注销先前注册的系统生命周期中断观察者令牌集合。
  func stopObserving(_ tokens: [AnyObject])
}

/// 抽象屏幕清洁多显示器防反光全屏蒙层的展示、实时更新、热插拔同步与隐藏协议。
@MainActor
public protocol ScreenCleaningOverlayPresenting: AnyObject {
  /// 为全部已连接显示器展示防反光全屏蒙层并应用初始会话快照。
  func showOverlays(
    for displays: [ScreenCleaningDisplayDescriptor],
    snapshot: ScreenCleaningSessionSnapshot
  )

  /// 向当前全部可见防反光蒙层推送最新的倒计时与长按解锁进度快照。
  func updateOverlays(snapshot: ScreenCleaningSessionSnapshot)

  /// 根据最新的已连接显示器集合动态增删或调整防反光全屏蒙层窗口。
  func reconcileOverlays(
    for displays: [ScreenCleaningDisplayDescriptor],
    snapshot: ScreenCleaningSessionSnapshot
  )

  /// 立即隐藏并销毁全部防反光全屏蒙层并恢复鼠标指针显示。
  func hideOverlays()
}

/// 抽象可取消定时任务句柄协议以支持确定性时钟测试与真实调度切换。
public protocol ScreenCleaningCancellable: AnyObject, Sendable {
  /// 取消当前定时任务并释放其持有的回调资源。
  func cancel()
}

/// 抽象协调器依赖的时间读取、周期计时器与独立硬兜底看门狗调度协议。
public protocol ScreenCleaningTimerScheduling: Sendable {
  /// 读取当前单调递增时间点秒数。
  func now() -> TimeInterval

  /// 在主线程按指定间隔调度周期性回调并返回可取消句柄。
  func scheduleMainRepeating(
    interval: TimeInterval,
    handler: @escaping @MainActor @Sendable () -> Void
  ) -> any ScreenCleaningCancellable

  /// 在独立后台队列调度单次硬兜底看门狗回调并返回可取消句柄。
  func scheduleWatchdog(
    delay: TimeInterval,
    handler: @escaping @Sendable () -> Void
  ) -> any ScreenCleaningCancellable
}
