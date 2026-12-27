// 实现屏幕清洁模式的可观测状态机协调器、长按 Esc 2 秒解锁计时、独立硬兜底看门狗与多显示器热插拔同步。

import Foundation
import Observation

/// 包装不可直接标记为 Sendable 的观察者令牌以支持析构阶段跨线程安全转交主线程注销。
private final class DisplayObserverTokenBox: @unchecked Sendable {
  let token: AnyObject

  /// 封装显示器热插拔观察者令牌。
  init(token: AnyObject) {
    self.token = token
  }
}

/// 包装系统休眠与锁屏观察者令牌数组以支持析构阶段跨线程安全转交主线程注销。
private final class LifecycleObserverTokensBox: @unchecked Sendable {
  let tokens: [AnyObject]

  /// 封装系统生命周期中断观察者令牌数组。
  init(tokens: [AnyObject]) {
    self.tokens = tokens
  }
}

/// 在协调器析构、看门狗触发或紧急中断时按代际安全释放拦截器、定时器、观察者与蒙层的隔离容器。
private final class ScreenCleaningTeardownBox: @unchecked Sendable {
  /// 保存受锁保护的活跃会话代际、定时器句柄与主线程清理回调。
  private struct State {
    var activeGeneration: UInt64?
    var countdownTimer: (any ScreenCleaningCancellable)?
    var escapeHoldTimer: (any ScreenCleaningCancellable)?
    var watchdogTimer: (any ScreenCleaningCancellable)?
    var displayObserverCleanup: (@MainActor @Sendable () -> Void)?
    var lifecycleObserverCleanup: (@MainActor @Sendable () -> Void)?
    var overlayHideCleanup: (@MainActor @Sendable () -> Void)?
  }

  let interceptor: any ScreenCleaningInputInterceptor
  private let lock = NSLock()
  private var state = State()

  /// 使用底层事件拦截器初始化同步安全清理容器。
  init(interceptor: any ScreenCleaningInputInterceptor) {
    self.interceptor = interceptor
  }

  /// 登记新会话代际与蒙层隐藏回调以启用代际隔离的看门狗与析构保护。
  func activateSession(
    generation: UInt64,
    overlayHideCleanup: (@MainActor @Sendable () -> Void)?
  ) {
    lock.withLock {
      state.activeGeneration = generation
      state.overlayHideCleanup = overlayHideCleanup
    }
  }

  /// 替换当前显示器热插拔观察者注销回调并立即清理旧观察者。
  func setDisplayObserverCleanup(_ cleanup: (@MainActor @Sendable () -> Void)?) {
    let previous = lock.withLock { () -> (@MainActor @Sendable () -> Void)? in
      let old = state.displayObserverCleanup
      state.displayObserverCleanup = cleanup
      return old
    }
    if let previous {
      ScreenCleaningCoordinator.runOnMainActor(previous)
    }
  }

  /// 替换当前系统休眠与锁屏观察者注销回调并立即清理旧观察者。
  func setLifecycleObserverCleanup(_ cleanup: (@MainActor @Sendable () -> Void)?) {
    let previous = lock.withLock { () -> (@MainActor @Sendable () -> Void)? in
      let old = state.lifecycleObserverCleanup
      state.lifecycleObserverCleanup = cleanup
      return old
    }
    if let previous {
      ScreenCleaningCoordinator.runOnMainActor(previous)
    }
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

  /// 仅当活跃代际号仍匹配指定看门狗代际时才同步释放输入锁并取消计时器。
  func teardownIfCurrent(generation: UInt64) -> Bool {
    let matchedTimers: [any ScreenCleaningCancellable]? = lock.withLock {
      guard state.activeGeneration == generation else { return nil }
      state.activeGeneration = nil
      let timers: [any ScreenCleaningCancellable] = [
        state.countdownTimer,
        state.escapeHoldTimer,
        state.watchdogTimer,
      ].compactMap { $0 }
      state.countdownTimer = nil
      state.escapeHoldTimer = nil
      state.watchdogTimer = nil
      return timers
    }
    guard let matchedTimers else { return false }
    interceptor.stop()
    for timer in matchedTimers {
      timer.cancel()
    }
    return true
  }

  /// 按先释放输入锁、再取消全部定时器、最后清理观察者与蒙层的顺序执行幂等清理。
  func teardownSync() {
    let drained:
      (
        timers: [any ScreenCleaningCancellable],
        displayCleanup: (@MainActor @Sendable () -> Void)?,
        lifecycleCleanup: (@MainActor @Sendable () -> Void)?,
        overlayCleanup: (@MainActor @Sendable () -> Void)?
      ) = lock.withLock {
        let timers: [any ScreenCleaningCancellable] = [
          state.countdownTimer,
          state.escapeHoldTimer,
          state.watchdogTimer,
        ].compactMap { $0 }
        let displayCleanup = state.displayObserverCleanup
        let lifecycleCleanup = state.lifecycleObserverCleanup
        let overlayCleanup = state.overlayHideCleanup
        state = State()
        return (timers, displayCleanup, lifecycleCleanup, overlayCleanup)
      }

    interceptor.stop()
    for timer in drained.timers {
      timer.cancel()
    }
    if drained.displayCleanup != nil
      || drained.lifecycleCleanup != nil
      || drained.overlayCleanup != nil
    {
      let displayCleanup = drained.displayCleanup
      let lifecycleCleanup = drained.lifecycleCleanup
      let overlayCleanup = drained.overlayCleanup
      ScreenCleaningCoordinator.runOnMainActor {
        displayCleanup?()
        lifecycleCleanup?()
        overlayCleanup?()
      }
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
  private let lifecycleObserver: any ScreenCleaningSystemLifecycleObserving
  private let scheduler: any ScreenCleaningTimerScheduling
  private let teardownBox: ScreenCleaningTeardownBox
  private weak var overlayPresenter: (any ScreenCleaningOverlayPresenting)?
  private var sessionGeneration: UInt64 = 0
  private var activeDurationSecs: Int = ScreenCleaningDurationPreset.defaultPreset.durationSecs
  private var sessionStartTime: TimeInterval?
  private var escapeHoldStartTime: TimeInterval?

  /// 使用可注入权限服务、输入拦截器、显示器提供器、蒙层控制器、时钟调度器与生命周期观察器初始化协调器。
  public init(
    permissionProvider: any ScreenCleaningPermissionChecking =
      MacOSScreenCleaningPermissionProvider(),
    interceptor: any ScreenCleaningInputInterceptor = CGEventTapInputInterceptor(),
    displayProvider: (any ScreenCleaningDisplayProviding)? = nil,
    overlayPresenter: (any ScreenCleaningOverlayPresenting)? = nil,
    scheduler: any ScreenCleaningTimerScheduling = SystemScreenCleaningScheduler(),
    lifecycleObserver: (any ScreenCleaningSystemLifecycleObserving)? = nil
  ) {
    let resolvedDisplayProvider = displayProvider ?? MacOSScreenCleaningDisplayProvider()
    self.permissionProvider = permissionProvider
    self.displayProvider = resolvedDisplayProvider
    self.lifecycleObserver = lifecycleObserver ?? MacOSScreenCleaningLifecycleObserver()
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
      let refreshed = permissionProvider.currentStatus()
      permissionStatus = refreshed
      state =
        refreshed.canInterceptInput
        ? .completed(.permissionDenied)
        : .permissionRequired(refreshed)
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
    let weakOverlay = overlayPresenter
    teardownBox.activateSession(
      generation: generation,
      overlayHideCleanup: { [weak weakOverlay] in
        weakOverlay?.hideOverlays()
      }
    )
    state = .active(snapshot)
    overlayPresenter?.showOverlays(for: connectedDisplays, snapshot: snapshot)

    registerDisplayHotplugObserver(generation: generation)
    registerSystemLifecycleObserver(generation: generation)
    scheduleSessionTimers(durationSecs: activeDurationSecs, generation: generation)
  }

  /// 优先释放输入锁，再清理全部计时器、显示器观察者与全屏蒙层并落盘结束原因。
  public func stopCleaning(reason: ScreenCleaningEndReason = .manualCancelled) {
    let wasActive = isActive
    sessionGeneration &+= 1
    teardownBox.teardownSync()
    if !wasActive {
      overlayPresenter?.hideOverlays()
    }
    sessionStartTime = nil
    escapeHoldStartTime = nil

    if wasActive {
      state = .completed(reason)
    }
  }

  /// 注册显示器热插拔监听器以便会话期间动态增删防反光蒙层窗口。
  private func registerDisplayHotplugObserver(generation: UInt64) {
    let token = displayProvider.observeDisplayChanges { [weak self] in
      self?.handleDisplayConfigurationChanged(generation: generation)
    }
    let tokenBox = DisplayObserverTokenBox(token: token)
    let provider = displayProvider
    teardownBox.setDisplayObserverCleanup {
      provider.stopObserving(tokenBox.token)
    }
  }

  /// 注册系统休眠、锁屏与会话切出监听器，在系统锁屏前立即释放输入锁防止无法输入解锁密码。
  private func registerSystemLifecycleObserver(generation: UInt64) {
    let tokens = lifecycleObserver.observeSystemInterruptions { [weak self] in
      self?.handleTapInterrupted(reason: .tapDisabledBySystem, generation: generation)
    }
    let tokensBox = LifecycleObserverTokensBox(tokens: tokens)
    let observer = lifecycleObserver
    teardownBox.setLifecycleObserverCleanup {
      observer.stopObserving(tokensBox.tokens)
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
    let box = teardownBox
    let watchdogTimer = scheduler.scheduleWatchdog(delay: watchdogDelay) { [weak self] in
      guard box.teardownIfCurrent(generation: generation) else { return }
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
  fileprivate nonisolated static func runOnMainActor(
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
