// 提供屏幕清洁模式单元测试专用的虚拟时钟、无副作用事件拦截器、权限桩、热插拔显示器桩与蒙层间谍。

import CoreGraphics
import Foundation

@testable import OhMyMacCore

/// 封装虚拟时钟中可取消测试定时条目的句柄对象。
final class VirtualTimerHandle: ScreenCleaningCancellable, @unchecked Sendable {
  private let lock = NSLock()
  private var onCancel: (() -> Void)?

  /// 使用取消动作闭包初始化虚拟定时器句柄。
  init(onCancel: @escaping () -> Void) {
    self.onCancel = onCancel
  }

  /// 幂等地取消对应虚拟定时条目。
  func cancel() {
    let action = lock.withLock { () -> (() -> Void)? in
      let current = onCancel
      onCancel = nil
      return current
    }
    action?()
  }
}

/// 零墙钟等待的确定性虚拟时钟调度器，支持模拟主线程倒计时停摆与独立看门狗触发。
final class VirtualScreenCleaningScheduler: ScreenCleaningTimerScheduling, @unchecked Sendable {
  /// 描述单个已登记的虚拟周期任务或看门狗单次任务。
  private struct Entry {
    let id: UUID
    var nextFireTime: TimeInterval
    let interval: TimeInterval?
    let isWatchdog: Bool
    let mainHandler: (@MainActor @Sendable () -> Void)?
    let backgroundHandler: (@Sendable () -> Void)?
  }

  private let lock = NSLock()
  private var currentTime: TimeInterval
  private var entries: [UUID: Entry] = [:]
  private var suppressRepeatingTicks = false
  private var latestWatchdogHandler: (@Sendable () -> Void)?

  /// 使用指定起始虚拟时间戳初始化确定性时钟调度器。
  init(startTime: TimeInterval = 1_000.0) {
    self.currentTime = startTime
  }

  /// 配置是否抑制主线程周期定时器回调以复现主线程倒计时停摆场景。
  func setSuppressMainRepeatingTicks(_ suppressed: Bool) {
    lock.withLock {
      suppressRepeatingTicks = suppressed
    }
  }

  /// 返回当前仍未取消的活跃虚拟定时器总数。
  var activeTimerCount: Int {
    lock.withLock { entries.count }
  }

  /// 读取当前虚拟时间点秒数。
  func now() -> TimeInterval {
    lock.withLock { currentTime }
  }

  /// 登记在主线程触发的虚拟周期定时器。
  func scheduleMainRepeating(
    interval: TimeInterval,
    handler: @escaping @MainActor @Sendable () -> Void
  ) -> any ScreenCleaningCancellable {
    let id = UUID()
    lock.withLock {
      entries[id] = Entry(
        id: id,
        nextFireTime: currentTime + interval,
        interval: interval,
        isWatchdog: false,
        mainHandler: handler,
        backgroundHandler: nil
      )
    }
    return VirtualTimerHandle { [weak self] in
      self?.removeEntry(id: id)
    }
  }

  /// 返回最近一次登记的硬兜底看门狗回调闭包供竞态回归测试手动触发。
  var lastWatchdogHandler: (@Sendable () -> Void)? {
    lock.withLock { latestWatchdogHandler }
  }

  /// 登记独立单次硬兜底看门狗虚拟定时器。
  func scheduleWatchdog(
    delay: TimeInterval,
    handler: @escaping @Sendable () -> Void
  ) -> any ScreenCleaningCancellable {
    let id = UUID()
    lock.withLock {
      latestWatchdogHandler = handler
      entries[id] = Entry(
        id: id,
        nextFireTime: currentTime + delay,
        interval: nil,
        isWatchdog: true,
        mainHandler: nil,
        backgroundHandler: handler
      )
    }
    return VirtualTimerHandle { [weak self] in
      self?.removeEntry(id: id)
    }
  }

  /// 按时间顺序推进虚拟时钟并在每个到期节点精确触发对应定时回调。
  @MainActor
  func advance(by delta: TimeInterval) {
    let targetTime = lock.withLock { currentTime + max(0.0, delta) }
    while let next = dequeueNextDueEntry(upTo: targetTime) {
      if next.isWatchdog {
        next.backgroundHandler?()
      } else {
        next.mainHandler?()
      }
    }
    lock.withLock {
      currentTime = targetTime
    }
  }

  /// 从虚拟事件队列提取时间最早且不晚于目标时刻的到期任务。
  private func dequeueNextDueEntry(upTo targetTime: TimeInterval) -> Entry? {
    lock.withLock {
      let due = entries.values
        .filter { $0.nextFireTime <= targetTime + 0.000_001 }
        .sorted { lhs, rhs in
          if abs(lhs.nextFireTime - rhs.nextFireTime) > 0.000_001 {
            return lhs.nextFireTime < rhs.nextFireTime
          }
          return !lhs.isWatchdog && rhs.isWatchdog
        }

      guard let earliest = due.first else { return nil }
      currentTime = earliest.nextFireTime

      if let interval = earliest.interval {
        var rescheduled = earliest
        rescheduled.nextFireTime = earliest.nextFireTime + interval
        entries[earliest.id] = rescheduled
        if suppressRepeatingTicks && !earliest.isWatchdog {
          return Entry(
            id: earliest.id,
            nextFireTime: earliest.nextFireTime,
            interval: interval,
            isWatchdog: false,
            mainHandler: nil,
            backgroundHandler: nil
          )
        }
      } else {
        entries.removeValue(forKey: earliest.id)
      }
      return earliest
    }
  }

  /// 从虚拟事件表移除已取消的定时器条目。
  private func removeEntry(id: UUID) {
    lock.withLock {
      _ = entries.removeValue(forKey: id)
    }
  }
}

/// 不触碰真实宿主机输入事件流的可控 EventTap 拦截器测试替身。
final class MockScreenCleaningInterceptor: ScreenCleaningInputInterceptor, @unchecked Sendable {
  /// 受锁保护的模拟拦截器调用计数与回调闭包状态。
  private struct State {
    var isActive = false
    var startCallCount = 0
    var stopCallCount = 0
    var shouldFailOnStart = false
    var onStartAttempt: (@Sendable () -> Void)?
    var onEscapeHoldStateChanged: (@Sendable (Bool) -> Void)?
    var onTapInterrupted: (@Sendable (ScreenCleaningEndReason) -> Void)?
  }

  private let lock = NSLock()
  private var state = State()
  private let onLifecycleEvent: (@Sendable (String) -> Void)?

  /// 初始化模拟事件拦截器并允许注入生命周期顺序追踪回调。
  init(onLifecycleEvent: (@Sendable (String) -> Void)? = nil) {
    self.onLifecycleEvent = onLifecycleEvent
  }

  var isActive: Bool {
    lock.withLock { state.isActive }
  }

  var startCallCount: Int {
    lock.withLock { state.startCallCount }
  }

  var stopCallCount: Int {
    lock.withLock { state.stopCallCount }
  }

  /// 配置下一次启动是否模拟底层创建 EventTap 失败。
  func setShouldFailOnStart(_ shouldFail: Bool) {
    lock.withLock {
      state.shouldFailOnStart = shouldFail
    }
  }

  /// 配置每次尝试启动拦截器前触发的副作用钩子（用于模拟启动瞬间权限被撤销）。
  func setOnStartAttempt(_ hook: (@Sendable () -> Void)?) {
    lock.withLock {
      state.onStartAttempt = hook
    }
  }

  /// 记录启动调用并保存 Esc 状态及系统中断回调。
  func start(
    onEscapeHoldStateChanged: @escaping @Sendable (Bool) -> Void,
    onTapInterrupted: @escaping @Sendable (ScreenCleaningEndReason) -> Void
  ) throws {
    let outcome: (fail: Bool, hook: (@Sendable () -> Void)?) = lock.withLock {
      state.startCallCount += 1
      let hook = state.onStartAttempt
      if state.shouldFailOnStart {
        return (true, hook)
      }
      state.isActive = true
      state.onEscapeHoldStateChanged = onEscapeHoldStateChanged
      state.onTapInterrupted = onTapInterrupted
      return (false, hook)
    }
    outcome.hook?()
    if outcome.fail {
      throw ScreenCleaningError.eventTapCreationFailed
    }
    onLifecycleEvent?("interceptor.start")
  }

  /// 幂等地停用模拟拦截器并记录释放顺序事件。
  func stop() {
    let wasActive = lock.withLock { () -> Bool in
      let active = state.isActive
      state.stopCallCount += 1
      state.isActive = false
      state.onEscapeHoldStateChanged = nil
      state.onTapInterrupted = nil
      return active
    }
    if wasActive {
      onLifecycleEvent?("interceptor.stop")
    }
  }

  /// 向协调器注入模拟的 Esc 按下或松开边沿信号。
  func simulateEscapeHold(_ isHeld: Bool) {
    let callback = lock.withLock { state.onEscapeHoldStateChanged }
    callback?(isHeld)
  }

  /// 向协调器注入模拟的系统强制中断 EventTap 信号。
  func simulateTapInterrupted(_ reason: ScreenCleaningEndReason) {
    let callback = lock.withLock { state.onTapInterrupted }
    callback?(reason)
  }
}

/// 可变权限状态与设置深链调用计数记录的权限提供器测试替身。
final class StubScreenCleaningPermissionProvider: ScreenCleaningPermissionChecking,
  @unchecked Sendable
{
  /// 受锁保护的模拟权限状态与方法调用统计。
  private struct State {
    var status: ScreenCleaningPermissionStatus
    var requestAccessibilityCount = 0
    var requestInputMonitoringCount = 0
    var openAccessibilitySettingsCount = 0
    var openInputMonitoringSettingsCount = 0
  }

  private let lock = NSLock()
  private var state: State

  /// 使用初始辅助功能与输入监控授权结果初始化模拟权限提供器。
  init(accessibilityGranted: Bool, inputMonitoringGranted: Bool) {
    self.state = State(
      status: ScreenCleaningPermissionStatus(
        accessibilityGranted: accessibilityGranted,
        inputMonitoringGranted: inputMonitoringGranted
      )
    )
  }

  /// 更新模拟的权限授权组合状态。
  func setPermissions(accessibility: Bool, inputMonitoring: Bool) {
    lock.withLock {
      state.status = ScreenCleaningPermissionStatus(
        accessibilityGranted: accessibility,
        inputMonitoringGranted: inputMonitoring
      )
    }
  }

  var openAccessibilitySettingsCount: Int {
    lock.withLock { state.openAccessibilitySettingsCount }
  }

  var openInputMonitoringSettingsCount: Int {
    lock.withLock { state.openInputMonitoringSettingsCount }
  }

  /// 返回当前模拟权限状态。
  func currentStatus() -> ScreenCleaningPermissionStatus {
    lock.withLock { state.status }
  }

  /// 记录辅助功能授权请求调用次数。
  func requestAccessibilityPermission() {
    lock.withLock { state.requestAccessibilityCount += 1 }
  }

  /// 记录输入监控授权请求调用次数并返回当前状态。
  @discardableResult
  func requestInputMonitoringPermission() -> Bool {
    lock.withLock {
      state.requestInputMonitoringCount += 1
      return state.status.inputMonitoringGranted
    }
  }

  /// 记录打开辅助功能系统设置面板调用次数。
  @MainActor
  func openAccessibilitySettings() {
    lock.withLock { state.openAccessibilitySettingsCount += 1 }
  }

  /// 记录打开输入监控系统设置面板调用次数。
  @MainActor
  func openInputMonitoringSettings() {
    lock.withLock { state.openInputMonitoringSettingsCount += 1 }
  }
}

/// 支持模拟外接显示器热插拔通知的确定性显示器提供器测试替身。
@MainActor
final class MockScreenCleaningDisplayProvider: ScreenCleaningDisplayProviding {
  /// 标识单个已注册热插拔观察者的内部令牌。
  private final class Token: NSObject {}

  private var displays: [ScreenCleaningDisplayDescriptor]
  private var observers: [ObjectIdentifier: @MainActor () -> Void] = [:]

  /// 使用初始显示器列表初始化模拟显示器提供器。
  init(displays: [ScreenCleaningDisplayDescriptor]) {
    self.displays = displays
  }

  var activeObserverCount: Int {
    observers.count
  }

  /// 返回当前模拟已连接显示器列表。
  func currentDisplays() -> [ScreenCleaningDisplayDescriptor] {
    displays
  }

  /// 登记显示器变更回调并返回唯一注销令牌。
  func observeDisplayChanges(_ handler: @escaping @MainActor () -> Void) -> AnyObject {
    let token = Token()
    observers[ObjectIdentifier(token)] = handler
    return token
  }

  /// 注销指定观察者令牌。
  func stopObserving(_ token: AnyObject) {
    observers.removeValue(forKey: ObjectIdentifier(token))
  }

  /// 替换显示器列表并向全部已登记观察者派发热插拔事件。
  func simulateHotplug(displays: [ScreenCleaningDisplayDescriptor]) {
    self.displays = displays
    for handler in Array(observers.values) {
      handler()
    }
  }
}

/// 记录防反光全屏蒙层展示、更新、热插拔重平衡与隐藏顺序的测试间谍对象。
@MainActor
final class SpyScreenCleaningOverlayPresenter: ScreenCleaningOverlayPresenting {
  private(set) var showCount = 0
  private(set) var updateCount = 0
  private(set) var reconcileCount = 0
  private(set) var hideCount = 0
  private(set) var activeDisplayIDs: [UInt32] = []
  private(set) var lastSnapshot: ScreenCleaningSessionSnapshot?
  private let onLifecycleEvent: (@Sendable (String) -> Void)?

  /// 初始化蒙层间谍并允许注入顺序记录回调。
  init(onLifecycleEvent: (@Sendable (String) -> Void)? = nil) {
    self.onLifecycleEvent = onLifecycleEvent
  }

  /// 记录蒙层展示调用与当前覆盖的显示器编号集合。
  func showOverlays(
    for displays: [ScreenCleaningDisplayDescriptor],
    snapshot: ScreenCleaningSessionSnapshot
  ) {
    showCount += 1
    activeDisplayIDs = displays.map(\.id)
    lastSnapshot = snapshot
    onLifecycleEvent?("overlay.show")
  }

  /// 记录蒙层快照刷新调用。
  func updateOverlays(snapshot: ScreenCleaningSessionSnapshot) {
    updateCount += 1
    lastSnapshot = snapshot
  }

  /// 记录显示器热插拔引起的蒙层重平衡调用与最新显示器集合。
  func reconcileOverlays(
    for displays: [ScreenCleaningDisplayDescriptor],
    snapshot: ScreenCleaningSessionSnapshot
  ) {
    reconcileCount += 1
    activeDisplayIDs = displays.map(\.id)
    lastSnapshot = snapshot
  }

  /// 记录蒙层隐藏调用并清空当前活跃显示器记录。
  func hideOverlays() {
    hideCount += 1
    activeDisplayIDs = []
    onLifecycleEvent?("overlay.hide")
  }
}

/// 线程安全记录关键生命周期事件顺序的辅助日志器。
final class EventSequenceRecorder: @unchecked Sendable {
  private let lock = NSLock()
  private var items: [String] = []

  /// 初始化顺序日志记录器。
  init() {}

  /// 追加单条事件标签。
  func record(_ event: String) {
    lock.withLock { items.append(event) }
  }

  /// 读取当前已记录的全部事件序列副本。
  var events: [String] {
    lock.withLock { items }
  }
}

/// 支持模拟系统休眠、锁屏与会话切出中断事件的确定性生命周期观察器测试替身。
@MainActor
final class MockScreenCleaningLifecycleObserver: ScreenCleaningSystemLifecycleObserving {
  /// 标识已注册系统中断观察者的测试令牌。
  private final class Token: NSObject {}

  private var handlers: [ObjectIdentifier: @MainActor () -> Void] = [:]

  /// 初始化模拟系统生命周期观察器。
  init() {}

  var activeObserverCount: Int {
    handlers.count
  }

  /// 登记中断回调并返回单个可注销令牌。
  func observeSystemInterruptions(_ handler: @escaping @MainActor () -> Void) -> [AnyObject] {
    let token = Token()
    handlers[ObjectIdentifier(token)] = handler
    return [token]
  }

  /// 注销指定观察者令牌集合。
  func stopObserving(_ tokens: [AnyObject]) {
    for token in tokens {
      handlers.removeValue(forKey: ObjectIdentifier(token))
    }
  }

  /// 模拟系统休眠或屏幕锁定通知并触发所有已注册回调。
  func simulateSystemInterruption() {
    for handler in Array(handlers.values) {
      handler()
    }
  }
}
