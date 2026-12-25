// 实现屏幕清洁模式的可观测状态机协调器、长按 Esc 2 秒解锁计时、独立硬兜底看门狗与多显示器热插拔同步。

import AppKit
import CoreGraphics
import Foundation
import Observation

/// 封装 GCD 定时源以实现可取消的周期或看门狗调度句柄。
private final class DispatchTimerHandle: ScreenCleaningCancellable, @unchecked Sendable {
  private let lock = NSLock()
  private var timer: (any DispatchSourceTimer)?

  /// 使用已配置的 GCD 定时源初始化可取消句柄。
  init(timer: any DispatchSourceTimer) {
    self.timer = timer
  }

  deinit {
    cancel()
  }

  /// 幂等地取消并释放底层 GCD 定时源。
  func cancel() {
    let activeTimer = lock.withLock { () -> (any DispatchSourceTimer)? in
      let current = timer
      timer = nil
      return current
    }
    activeTimer?.setEventHandler {}
    activeTimer?.cancel()
  }
}

/// 基于系统单调时钟与独立高优先级队列的生产级计时与看门狗调度器。
public struct SystemScreenCleaningScheduler: ScreenCleaningTimerScheduling {
  private static let watchdogQueue = DispatchQueue(  // 独立于主线程的硬兜底看门狗高优先级队列
    label: "dev.ohmymac.screen-cleaning.watchdog",
    qos: .userInteractive
  )

  /// 初始化生产级屏幕清洁定时器调度器。
  public init() {}

  /// 读取当前进程单调递增运行时间秒数。
  public func now() -> TimeInterval {
    ProcessInfo.processInfo.systemUptime
  }

  /// 在主队列按固定周期调度重复回调任务。
  public func scheduleMainRepeating(
    interval: TimeInterval,
    handler: @escaping @MainActor @Sendable () -> Void
  ) -> any ScreenCleaningCancellable {
    let clamped = max(0.01, interval)
    let timer = DispatchSource.makeTimerSource(flags: [], queue: .main)
    timer.schedule(deadline: .now() + clamped, repeating: clamped, leeway: .milliseconds(10))
    timer.setEventHandler {
      MainActor.assumeIsolated {
        handler()
      }
    }
    timer.resume()
    return DispatchTimerHandle(timer: timer)
  }

  /// 在独立后台高优先级队列调度单次硬兜底看门狗任务。
  public func scheduleWatchdog(
    delay: TimeInterval,
    handler: @escaping @Sendable () -> Void
  ) -> any ScreenCleaningCancellable {
    let clamped = max(0.01, delay)
    let timer = DispatchSource.makeTimerSource(flags: [], queue: Self.watchdogQueue)
    timer.schedule(deadline: .now() + clamped, leeway: .milliseconds(25))
    timer.setEventHandler {
      handler()
    }
    timer.resume()
    return DispatchTimerHandle(timer: timer)
  }
}

/// 基于 AppKit NSScreen 枚举连接显示器并监听显示器参数变更的生产级实现。
@MainActor
public final class MacOSScreenCleaningDisplayProvider: ScreenCleaningDisplayProviding {
  private static let screenNumberKey = NSDeviceDescriptionKey("NSScreenNumber")  // 显示器编号键

  /// 初始化原生 macOS 显示器信息提供器。
  public init() {}

  /// 枚举当前全部已连接屏幕并提取显示编号、名称与全局边界区域。
  public func currentDisplays() -> [ScreenCleaningDisplayDescriptor] {
    NSScreen.screens.enumerated().map { index, screen in
      let rawID = (screen.deviceDescription[Self.screenNumberKey] as? NSNumber)?.uint32Value
      let displayID = rawID ?? UInt32(index + 1)
      return ScreenCleaningDisplayDescriptor(
        id: displayID,
        name: screen.localizedName,
        frame: screen.frame
      )
    }
  }

  /// 订阅显示器参数热插拔通知并在主线程触发外部回调。
  public func observeDisplayChanges(_ handler: @escaping @MainActor () -> Void) -> AnyObject {
    NotificationCenter.default.addObserver(
      forName: NSApplication.didChangeScreenParametersNotification,
      object: nil,
      queue: .main
    ) { _ in
      MainActor.assumeIsolated {
        handler()
      }
    }
  }

  /// 注销已注册的显示器参数热插拔观察者令牌。
  public func stopObserving(_ token: AnyObject) {
    NotificationCenter.default.removeObserver(token)
  }
}

/// 在协调器析构或紧急中断时同步释放输入拦截器与定时器的隔离安全容器。
private final class ScreenCleaningTeardownBox: @unchecked Sendable {
  /// 保存需随协调器销毁同步清理的定时器句柄集合。
  private struct State {
    var countdownTimer: (any ScreenCleaningCancellable)?
    var escapeHoldTimer: (any ScreenCleaningCancellable)?
    var watchdogTimer: (any ScreenCleaningCancellable)?
  }

  let interceptor: any ScreenCleaningInputInterceptor
  private let lock = NSLock()
  private var state = State()

  /// 使用底层事件拦截器初始化同步安全清理容器。
  init(interceptor: any ScreenCleaningInputInterceptor) {
    self.interceptor = interceptor
  }

  /// 更新当前活跃的倒计时定时器句柄并取消旧句柄。
  func setCountdownTimer(_ timer: (any ScreenCleaningCancellable)?) {
    let previous = lock.withLock { () -> (any ScreenCleaningCancellable)? in
      let old = state.countdownTimer
      state.countdownTimer = timer
      return old
    }
    previous?.cancel()
  }

  /// 更新当前活跃的 Esc 长按进度定时器句柄并取消旧句柄。
  func setEscapeHoldTimer(_ timer: (any ScreenCleaningCancellable)?) {
    let previous = lock.withLock { () -> (any ScreenCleaningCancellable)? in
      let old = state.escapeHoldTimer
      state.escapeHoldTimer = timer
      return old
    }
    previous?.cancel()
  }

  /// 更新当前活跃的硬兜底看门狗句柄并取消旧句柄。
  func setWatchdogTimer(_ timer: (any ScreenCleaningCancellable)?) {
    let previous = lock.withLock { () -> (any ScreenCleaningCancellable)? in
      let old = state.watchdogTimer
      state.watchdogTimer = timer
      return old
    }
    previous?.cancel()
  }

  /// 按先释放输入锁再取消全部定时器的固定顺序执行幂等同步清理。
  func teardownSync() {
    interceptor.stop()
    let timers: [any ScreenCleaningCancellable] = lock.withLock {
      let current: [any ScreenCleaningCancellable] = [
        state.countdownTimer,
        state.escapeHoldTimer,
        state.watchdogTimer,
      ].compactMap { $0 }
      state = State()
      return current
    }
    for timer in timers {
      timer.cancel()
    }
  }
}

/// 统一驱动屏幕清洁模式的权限检查、防死锁输入拦截、倒计时、长按 Esc 解锁与多显示器蒙层同步协调器。
@Observable
@MainActor
public final class ScreenCleaningCoordinator {
  public static let escapeHoldRequiredSecs: TimeInterval = 2.0  // 提前解锁需持续按住 Esc 的秒数
  public static let failsafeMarginSecs: TimeInterval = 2.0  // 独立硬兜底看门狗额外宽限秒数
  public static let countdownTickSecs: TimeInterval = 1.0  // 倒计时刷新步进间隔秒数
  public static let escapeProgressTickSecs: TimeInterval = 0.05  // 长按 Esc 进度环采样周期秒数

  public var selectedPreset: ScreenCleaningDurationPreset = .defaultPreset
  public private(set) var state: ScreenCleaningState = .idle
  public private(set) var permissionStatus: ScreenCleaningPermissionStatus
  public private(set) var connectedDisplays: [ScreenCleaningDisplayDescriptor]

  private let permissionProvider: any ScreenCleaningPermissionChecking
  private let displayProvider: any ScreenCleaningDisplayProviding
  private let scheduler: any ScreenCleaningTimerScheduling
  private let teardownBox: ScreenCleaningTeardownBox
  private weak var overlayPresenter: (any ScreenCleaningOverlayPresenting)?
  private var displayObserverToken: AnyObject?
  private var sessionGeneration: UInt64 = 0
  private var activeDurationSecs: Int = ScreenCleaningDurationPreset.defaultPreset.durationSecs
  private var sessionStartTime: TimeInterval?
  private var escapeHoldStartTime: TimeInterval?

  /// 使用可注入权限服务、输入拦截器、显示器提供器、蒙层控制器与时钟调度器初始化屏幕清洁协调器。
  public init(
    permissionProvider: any ScreenCleaningPermissionChecking =
      MacOSScreenCleaningPermissionProvider(),
    interceptor: any ScreenCleaningInputInterceptor = CGEventTapInputInterceptor(),
    displayProvider: (any ScreenCleaningDisplayProviding)? = nil,
    overlayPresenter: (any ScreenCleaningOverlayPresenting)? = nil,
    scheduler: any ScreenCleaningTimerScheduling = SystemScreenCleaningScheduler()
  ) {
    let resolvedDisplayProvider = displayProvider ?? MacOSScreenCleaningDisplayProvider()
    self.permissionProvider = permissionProvider
    self.displayProvider = resolvedDisplayProvider
    self.scheduler = scheduler
    self.teardownBox = ScreenCleaningTeardownBox(interceptor: interceptor)
    self.overlayPresenter = overlayPresenter
    self.permissionStatus = permissionProvider.currentStatus()
    self.connectedDisplays = resolvedDisplayProvider.currentDisplays()
  }

  deinit {
    teardownBox.teardownSync()
  }

  public var isActive: Bool {
    if case .active = state {
      return true
    }
    return false
  }

  public var activeSnapshot: ScreenCleaningSessionSnapshot? {
    if case .active(let snapshot) = state {
      return snapshot
    }
    return nil
  }

  public var connectedDisplayCount: Int {
    max(1, connectedDisplays.count)
  }

  /// 绑定或替换用于承接多显示器全屏蒙层渲染的外部控制器。
  public func attachOverlayPresenter(_ presenter: any ScreenCleaningOverlayPresenting) {
    overlayPresenter = presenter
  }

  /// 刷新当前系统权限状态与已连接显示器列表并在权限就绪后解除受阻态。
  @discardableResult
  public func refreshEnvironment() -> ScreenCleaningPermissionStatus {
    let latest = permissionProvider.currentStatus()
    permissionStatus = latest
    connectedDisplays = displayProvider.currentDisplays()
    if case .permissionRequired = state {
      state = latest.canInterceptInput ? .idle : .permissionRequired(latest)
    }
    return latest
  }

  /// 触发系统辅助功能授权提示并打开对应系统设置面板。
  public func grantAccessibilityPermission() {
    permissionProvider.requestAccessibilityPermission()
    permissionProvider.openAccessibilitySettings()
    _ = refreshEnvironment()
  }

  /// 请求系统输入监控权限并打开对应系统设置面板。
  public func grantInputMonitoringPermission() {
    _ = permissionProvider.requestInputMonitoringPermission()
    permissionProvider.openInputMonitoringSettings()
    _ = refreshEnvironment()
  }

  /// 打开首个缺失权限对应的系统设置隐私面板。
  public func openMissingPermissionSettings() {
    let latest = refreshEnvironment()
    if !latest.accessibilityGranted {
      grantAccessibilityPermission()
    } else if !latest.inputMonitoringGranted {
      grantInputMonitoringPermission()
    }
  }

  /// 将已完成或权限受阻的提示态重置回空闲就绪状态。
  public func resetToIdle() {
    guard !isActive else { return }
    state = .idle
  }

  /// 校验权限、激活防死锁 EventTap 与多显示器蒙层并同步启动倒计时与硬兜底看门狗。
  public func startCleaning(preset: ScreenCleaningDurationPreset? = nil) {
    guard !isActive else { return }
    let targetPreset = preset ?? selectedPreset
    selectedPreset = targetPreset

    let latestPermissions = permissionProvider.currentStatus()
    permissionStatus = latestPermissions
    connectedDisplays = displayProvider.currentDisplays()

    guard latestPermissions.canInterceptInput else {
      state = .permissionRequired(latestPermissions)
      return
    }

    sessionGeneration &+= 1
    let generation = sessionGeneration

    do {
      try teardownBox.interceptor.start(
        onEscapeHoldStateChanged: { [weak self] isHeld in
          Self.runOnMainActor {
            self?.handleEscapeHoldChanged(isHeld: isHeld, generation: generation)
          }
        },
        onTapInterrupted: { [weak self] reason in
          Self.runOnMainActor {
            self?.handleTapInterrupted(reason: reason, generation: generation)
          }
        }
      )
    } catch {
      teardownBox.teardownSync()
      state = .completed(.permissionDenied)
      return
    }

    activeDurationSecs = targetPreset.durationSecs
    sessionStartTime = scheduler.now()
    escapeHoldStartTime = nil

    let snapshot = ScreenCleaningSessionSnapshot(
      durationSecs: activeDurationSecs,
      remainingSecs: activeDurationSecs,
      escapeHoldProgress: 0.0,
      displayCount: connectedDisplayCount,
      isEventTapActive: teardownBox.interceptor.isActive
    )
    state = .active(snapshot)
    overlayPresenter?.showOverlays(for: connectedDisplays, snapshot: snapshot)

    registerDisplayHotplugObserver(generation: generation)
    scheduleSessionTimers(durationSecs: activeDurationSecs, generation: generation)
  }

  /// 优先释放输入锁，再清理全部计时器、显示器观察者与全屏蒙层并落盘结束原因。
  public func stopCleaning(reason: ScreenCleaningEndReason = .manualCancelled) {
    let wasActive = isActive
    sessionGeneration &+= 1
    teardownBox.teardownSync()

    if let token = displayObserverToken {
      displayProvider.stopObserving(token)
      displayObserverToken = nil
    }

    overlayPresenter?.hideOverlays()
    sessionStartTime = nil
    escapeHoldStartTime = nil

    if wasActive {
      state = .completed(reason)
    }
  }

  /// 注册显示器热插拔监听器以便会话期间动态增删防反光蒙层窗口。
  private func registerDisplayHotplugObserver(generation: UInt64) {
    if let existing = displayObserverToken {
      displayProvider.stopObserving(existing)
    }
    displayObserverToken = displayProvider.observeDisplayChanges { [weak self] in
      self?.handleDisplayConfigurationChanged(generation: generation)
    }
  }

  /// 启动常规秒级倒计时以及独立于主线程的硬兜底看门狗定时器。
  private func scheduleSessionTimers(durationSecs: Int, generation: UInt64) {
    let countdownTimer = scheduler.scheduleMainRepeating(interval: Self.countdownTickSecs) {
      [weak self] in
      self?.handleCountdownTick(generation: generation)
    }
    teardownBox.setCountdownTimer(countdownTimer)

    let watchdogDelay = TimeInterval(durationSecs) + Self.failsafeMarginSecs
    let interceptor = teardownBox.interceptor
    let watchdogTimer = scheduler.scheduleWatchdog(delay: watchdogDelay) { [weak self] in
      interceptor.stop()
      Self.runOnMainActor {
        self?.handleWatchdogTriggered(generation: generation)
      }
    }
    teardownBox.setWatchdogTimer(watchdogTimer)
  }

  /// 处理每秒倒计时步进并在倒计时归零时自动释放输入锁与蒙层。
  private func handleCountdownTick(generation: UInt64) {
    guard isActive, sessionGeneration == generation, let startTime = sessionStartTime else {
      return
    }
    let elapsed = max(0.0, scheduler.now() - startTime)
    let remaining = max(0, activeDurationSecs - Int(floor(elapsed + 0.000_1)))
    if remaining <= 0 {
      stopCleaning(reason: .countdownExpired)
      return
    }
    publishActiveSnapshot(remainingSecs: remaining, escapeHoldProgress: currentEscapeProgress())
  }

  /// 处理独立硬兜底看门狗超时事件并强制完成会话清理。
  private func handleWatchdogTriggered(generation: UInt64) {
    guard isActive, sessionGeneration == generation else { return }
    stopCleaning(reason: .failsafeTriggered)
  }

  /// 处理系统意外禁用 EventTap 的故障信号并立即安全退出清洁模式。
  private func handleTapInterrupted(reason: ScreenCleaningEndReason, generation: UInt64) {
    guard isActive, sessionGeneration == generation else { return }
    stopCleaning(reason: reason)
  }

  /// 处理 Esc 按下与松开边沿转换，驱动 2 秒进度环并在提前松开时立即清零。
  private func handleEscapeHoldChanged(isHeld: Bool, generation: UInt64) {
    guard isActive, sessionGeneration == generation else { return }
    if isHeld {
      guard escapeHoldStartTime == nil else { return }
      escapeHoldStartTime = scheduler.now()
      let holdTimer = scheduler.scheduleMainRepeating(interval: Self.escapeProgressTickSecs) {
        [weak self] in
        self?.handleEscapeProgressTick(generation: generation)
      }
      teardownBox.setEscapeHoldTimer(holdTimer)
      publishActiveSnapshot(remainingSecs: currentRemainingSecs(), escapeHoldProgress: 0.0)
    } else {
      escapeHoldStartTime = nil
      teardownBox.setEscapeHoldTimer(nil)
      publishActiveSnapshot(remainingSecs: currentRemainingSecs(), escapeHoldProgress: 0.0)
    }
  }

  /// 持续采样 Esc 长按持续时长并在达到 2 秒阈值时立即提前解锁。
  private func handleEscapeProgressTick(generation: UInt64) {
    guard isActive, sessionGeneration == generation, let holdStart = escapeHoldStartTime else {
      teardownBox.setEscapeHoldTimer(nil)
      return
    }
    let heldDuration = max(0.0, scheduler.now() - holdStart)
    let progress = min(1.0, heldDuration / Self.escapeHoldRequiredSecs)
    if heldDuration + 0.000_1 >= Self.escapeHoldRequiredSecs {
      stopCleaning(reason: .holdEscapeUnlocked)
      return
    }
    publishActiveSnapshot(remainingSecs: currentRemainingSecs(), escapeHoldProgress: progress)
  }

  /// 响应会话期间的外接显示器插拔事件并同步更新蒙层集合与显示数量。
  private func handleDisplayConfigurationChanged(generation: UInt64) {
    guard isActive, sessionGeneration == generation else { return }
    connectedDisplays = displayProvider.currentDisplays()
    let snapshot = ScreenCleaningSessionSnapshot(
      durationSecs: activeDurationSecs,
      remainingSecs: currentRemainingSecs(),
      escapeHoldProgress: currentEscapeProgress(),
      displayCount: connectedDisplayCount,
      isEventTapActive: teardownBox.interceptor.isActive
    )
    state = .active(snapshot)
    overlayPresenter?.reconcileOverlays(for: connectedDisplays, snapshot: snapshot)
  }

  /// 按当前时钟计算剩余倒计时秒数。
  private func currentRemainingSecs() -> Int {
    guard let startTime = sessionStartTime else { return activeDurationSecs }
    let elapsed = max(0.0, scheduler.now() - startTime)
    return max(0, activeDurationSecs - Int(floor(elapsed + 0.000_1)))
  }

  /// 按当前时钟计算 Esc 长按解锁进度比例。
  private func currentEscapeProgress() -> Double {
    guard let holdStart = escapeHoldStartTime else { return 0.0 }
    let held = max(0.0, scheduler.now() - holdStart)
    return min(1.0, held / Self.escapeHoldRequiredSecs)
  }

  /// 构建最新活跃会话快照并同步推送至状态机与全部全屏蒙层。
  private func publishActiveSnapshot(remainingSecs: Int, escapeHoldProgress: Double) {
    let snapshot = ScreenCleaningSessionSnapshot(
      durationSecs: activeDurationSecs,
      remainingSecs: remainingSecs,
      escapeHoldProgress: escapeHoldProgress,
      displayCount: connectedDisplayCount,
      isEventTapActive: teardownBox.interceptor.isActive
    )
    state = .active(snapshot)
    overlayPresenter?.updateOverlays(snapshot: snapshot)
  }

  /// 在已在主线程时同步执行主隔离闭包，否则派发至主线程异步执行。
  private nonisolated static func runOnMainActor(
    _ action: @escaping @MainActor @Sendable () -> Void
  ) {
    if Thread.isMainThread {
      MainActor.assumeIsolated {
        action()
      }
    } else {
      Task { @MainActor in
        action()
      }
    }
  }
}
