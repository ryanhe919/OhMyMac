// 验证屏幕清洁模式倒计时过期、长按 Esc 2 秒解锁、独立看门狗兜底、多屏热插拔、权限受阻及防死锁销毁路径。

import CoreGraphics
import Foundation
import Testing

@testable import OhMyMacCore

/// 屏幕清洁模式核心状态机、Esc 边沿判定、看门狗兜底与防死锁销毁单元测试套件。
@Suite("ScreenCleaningUnitTests", .serialized)
struct ScreenCleaningUnitTests {
  private static let primaryDisplay = ScreenCleaningDisplayDescriptor(  // 测试用内置主显示器描述符
    id: 101,
    name: "Built-in Retina Display",
    frame: CGRect(x: 0, y: 0, width: 1512, height: 982)
  )
  private static let externalDisplay = ScreenCleaningDisplayDescriptor(  // 测试用外接 4K 显示器描述符
    id: 202,
    name: "Studio Display",
    frame: CGRect(x: 1512, y: 0, width: 2560, height: 1440)
  )

  /// 验证倒计时归零后自动按先释放 EventTap 再隐藏蒙层的顺序恢复输入并落盘 countdownExpired。
  @Test("Countdown expiry releases EventTap before hiding overlays and transitions cleanly")
  @MainActor
  func countdownAutoExpiryReleasesEventTapAndRestoresState() {
    let sequence = EventSequenceRecorder()
    let permissions = StubScreenCleaningPermissionProvider(
      accessibilityGranted: true,
      inputMonitoringGranted: true
    )
    let interceptor = MockScreenCleaningInterceptor { sequence.record($0) }
    let displayProvider = MockScreenCleaningDisplayProvider(displays: [Self.primaryDisplay])
    let overlay = SpyScreenCleaningOverlayPresenter { sequence.record($0) }
    let scheduler = VirtualScreenCleaningScheduler()

    let coordinator = ScreenCleaningCoordinator(
      permissionProvider: permissions,
      interceptor: interceptor,
      displayProvider: displayProvider,
      overlayPresenter: overlay,
      scheduler: scheduler
    )

    #expect(coordinator.selectedPreset == .twoMinutes)
    coordinator.startCleaning()
    #expect(coordinator.isActive)
    #expect(interceptor.isActive)
    #expect(coordinator.activeSnapshot?.remainingSecs == 120)
    #expect(coordinator.activeSnapshot?.formattedRemainingTime == "02:00")

    scheduler.advance(by: 60.0)
    #expect(coordinator.isActive)
    #expect(coordinator.activeSnapshot?.remainingSecs == 60)
    #expect(coordinator.activeSnapshot?.formattedRemainingTime == "01:00")

    scheduler.advance(by: 60.0)
    #expect(!coordinator.isActive)
    #expect(coordinator.state == .completed(.countdownExpired))
    #expect(!interceptor.isActive)
    #expect(interceptor.stopCallCount == 1)
    #expect(overlay.hideCount == 1)
    #expect(displayProvider.activeObserverCount == 0)
    #expect(scheduler.activeTimerCount == 0)
    #expect(
      sequence.events == ["interceptor.start", "overlay.show", "interceptor.stop", "overlay.hide"]
    )
  }

  /// 验证长按 Esc 未满 2 秒松开会归零进度且不解锁，连续按住满 2 秒立即提前解锁。
  @Test("Hold Esc for 0.8s resets to 0.0 without unlocking, while holding 2.0s unlocks early")
  @MainActor
  func escapeHoldEarlyReleaseResetsAndTwoSecondHoldUnlocks() {
    let permissions = StubScreenCleaningPermissionProvider(
      accessibilityGranted: true,
      inputMonitoringGranted: true
    )
    let interceptor = MockScreenCleaningInterceptor()
    let displayProvider = MockScreenCleaningDisplayProvider(displays: [Self.primaryDisplay])
    let overlay = SpyScreenCleaningOverlayPresenter()
    let scheduler = VirtualScreenCleaningScheduler()

    let coordinator = ScreenCleaningCoordinator(
      permissionProvider: permissions,
      interceptor: interceptor,
      displayProvider: displayProvider,
      overlayPresenter: overlay,
      scheduler: scheduler
    )

    coordinator.startCleaning(preset: .fiveMinutes)
    #expect(coordinator.activeSnapshot?.durationSecs == 300)

    interceptor.simulateEscapeHold(true)
    scheduler.advance(by: 0.8)
    let midProgress = coordinator.activeSnapshot?.escapeHoldProgress ?? 0.0
    #expect(coordinator.isActive)
    #expect(abs(midProgress - 0.4) < 0.03)

    interceptor.simulateEscapeHold(false)
    #expect(coordinator.isActive)
    #expect(coordinator.activeSnapshot?.escapeHoldProgress == 0.0)
    #expect(interceptor.isActive)

    scheduler.advance(by: 2.0)
    #expect(coordinator.isActive)
    #expect(coordinator.activeSnapshot?.escapeHoldProgress == 0.0)

    interceptor.simulateEscapeHold(true)
    scheduler.advance(by: 1.0)
    let halfway = coordinator.activeSnapshot?.escapeHoldProgress ?? 0.0
    #expect(coordinator.isActive)
    #expect(abs(halfway - 0.5) < 0.03)

    scheduler.advance(by: 1.0)
    #expect(!coordinator.isActive)
    #expect(coordinator.state == .completed(.holdEscapeUnlocked))
    #expect(!interceptor.isActive)
    #expect(overlay.hideCount == 1)
    #expect(scheduler.activeTimerCount == 0)
  }

  /// 验证即使常规倒计时停摆，独立硬兜底看门狗仍会在 duration+2s 强制释放 EventTap 并退出。
  @Test(
    "Failsafe watchdog triggers at duration + 2s and releases EventTap even if countdown stalls")
  @MainActor
  func failsafeWatchdogReleasesEventTapWhenCountdownStalls() {
    let permissions = StubScreenCleaningPermissionProvider(
      accessibilityGranted: true,
      inputMonitoringGranted: true
    )
    let interceptor = MockScreenCleaningInterceptor()
    let displayProvider = MockScreenCleaningDisplayProvider(displays: [Self.primaryDisplay])
    let overlay = SpyScreenCleaningOverlayPresenter()
    let scheduler = VirtualScreenCleaningScheduler()
    scheduler.setSuppressMainRepeatingTicks(true)

    let coordinator = ScreenCleaningCoordinator(
      permissionProvider: permissions,
      interceptor: interceptor,
      displayProvider: displayProvider,
      overlayPresenter: overlay,
      scheduler: scheduler
    )

    coordinator.startCleaning(preset: .oneMinute)
    #expect(coordinator.isActive)
    #expect(interceptor.isActive)

    scheduler.advance(by: 61.5)
    #expect(coordinator.isActive)
    #expect(interceptor.isActive)

    scheduler.advance(by: 0.6)
    #expect(!coordinator.isActive)
    #expect(coordinator.state == .completed(.failsafeTriggered))
    #expect(!interceptor.isActive)
    #expect(interceptor.stopCallCount >= 1)
    #expect(overlay.hideCount == 1)
    #expect(scheduler.activeTimerCount == 0)
  }

  /// 验证会话激活期间外接显示器 1 -> 2 -> 1 热插拔会实时同步蒙层窗口集合与显示计数。
  @Test("Multi-display hotplug 1 -> 2 -> 1 reconciles overlays and updates snapshot displayCount")
  @MainActor
  func multiDisplayHotplugReconcilesOverlaysDynamically() {
    let permissions = StubScreenCleaningPermissionProvider(
      accessibilityGranted: true,
      inputMonitoringGranted: true
    )
    let interceptor = MockScreenCleaningInterceptor()
    let displayProvider = MockScreenCleaningDisplayProvider(displays: [Self.primaryDisplay])
    let overlay = SpyScreenCleaningOverlayPresenter()
    let scheduler = VirtualScreenCleaningScheduler()

    let coordinator = ScreenCleaningCoordinator(
      permissionProvider: permissions,
      interceptor: interceptor,
      displayProvider: displayProvider,
      overlayPresenter: overlay,
      scheduler: scheduler
    )

    coordinator.startCleaning(preset: .twoMinutes)
    #expect(overlay.activeDisplayIDs == [101])
    #expect(coordinator.activeSnapshot?.displayCount == 1)

    displayProvider.simulateHotplug(displays: [Self.primaryDisplay, Self.externalDisplay])
    #expect(overlay.reconcileCount == 1)
    #expect(overlay.activeDisplayIDs == [101, 202])
    #expect(coordinator.activeSnapshot?.displayCount == 2)
    #expect(overlay.lastSnapshot?.displayCount == 2)

    displayProvider.simulateHotplug(displays: [Self.primaryDisplay])
    #expect(overlay.reconcileCount == 2)
    #expect(overlay.activeDisplayIDs == [101])
    #expect(coordinator.activeSnapshot?.displayCount == 1)

    coordinator.stopCleaning(reason: .manualCancelled)
    #expect(coordinator.state == .completed(.manualCancelled))
    #expect(displayProvider.activeObserverCount == 0)
    displayProvider.simulateHotplug(displays: [Self.primaryDisplay, Self.externalDisplay])
    #expect(overlay.reconcileCount == 2)
  }

  /// 验证缺少辅助功能或输入监控权限时安全转入 permissionRequired 且绝不启动 EventTap。
  @Test("Missing Accessibility or Input Monitoring refuses lock safely and exposes deep links")
  @MainActor
  func missingPermissionsTransitionsSafelyWithoutStartingEventTap() {
    #expect(
      ScreenCleaningPermissionStatus.accessibilitySettingsURL?.absoluteString.contains(
        "Privacy_Accessibility"
      ) == true
    )
    #expect(
      ScreenCleaningPermissionStatus.inputMonitoringSettingsURL?.absoluteString.contains(
        "Privacy_ListenEvent"
      ) == true
    )

    let combinations: [(Bool, Bool)] = [(false, false), (true, false), (false, true)]
    for (accessibility, inputMonitoring) in combinations {
      let permissions = StubScreenCleaningPermissionProvider(
        accessibilityGranted: accessibility,
        inputMonitoringGranted: inputMonitoring
      )
      let interceptor = MockScreenCleaningInterceptor()
      let displayProvider = MockScreenCleaningDisplayProvider(displays: [Self.primaryDisplay])
      let overlay = SpyScreenCleaningOverlayPresenter()
      let scheduler = VirtualScreenCleaningScheduler()

      let coordinator = ScreenCleaningCoordinator(
        permissionProvider: permissions,
        interceptor: interceptor,
        displayProvider: displayProvider,
        overlayPresenter: overlay,
        scheduler: scheduler
      )

      coordinator.startCleaning()
      #expect(!coordinator.isActive)
      #expect(
        coordinator.state
          == .permissionRequired(
            ScreenCleaningPermissionStatus(
              accessibilityGranted: accessibility,
              inputMonitoringGranted: inputMonitoring
            )
          )
      )
      #expect(interceptor.startCallCount == 0)
      #expect(!interceptor.isActive)
      #expect(overlay.showCount == 0)

      coordinator.openMissingPermissionSettings()
      if !accessibility {
        #expect(permissions.openAccessibilitySettingsCount == 1)
      } else {
        #expect(permissions.openInputMonitoringSettingsCount == 1)
      }

      permissions.setPermissions(accessibility: true, inputMonitoring: true)
      _ = coordinator.refreshEnvironment()
      #expect(coordinator.state == .idle)
      coordinator.startCleaning()
      #expect(coordinator.isActive)
      coordinator.stopCleaning()
    }
  }

  /// 验证协调器析构、底层启动失败、系统中断事件、Esc 连发过滤与紧急销毁注册表的防死锁保障。
  @Test("Deinit, tap creation failure, tapDisabled interruption, and Esc tracker prevent deadlocks")
  @MainActor
  func antiDeadlockDeinitInterruptionTrackerAndEmergencyRegistry() {
    let interceptor = MockScreenCleaningInterceptor()
    let permissions = StubScreenCleaningPermissionProvider(
      accessibilityGranted: true,
      inputMonitoringGranted: true
    )
    let displayProvider = MockScreenCleaningDisplayProvider(displays: [Self.primaryDisplay])
    let scheduler = VirtualScreenCleaningScheduler()

    let deinitOverlay = SpyScreenCleaningOverlayPresenter()
    do {
      let scopedCoordinator = ScreenCleaningCoordinator(
        permissionProvider: permissions,
        interceptor: interceptor,
        displayProvider: displayProvider,
        overlayPresenter: deinitOverlay,
        scheduler: scheduler
      )
      scopedCoordinator.startCleaning()
      #expect(interceptor.isActive)
      #expect(displayProvider.activeObserverCount == 1)
      #expect(deinitOverlay.showCount == 1)
    }
    #expect(!interceptor.isActive)
    #expect(interceptor.stopCallCount >= 1)
    #expect(scheduler.activeTimerCount == 0)
    #expect(displayProvider.activeObserverCount == 0)
    #expect(deinitOverlay.hideCount == 1)

    let failingInterceptor = MockScreenCleaningInterceptor()
    failingInterceptor.setShouldFailOnStart(true)
    let failOverlay = SpyScreenCleaningOverlayPresenter()
    let failCoordinator = ScreenCleaningCoordinator(
      permissionProvider: permissions,
      interceptor: failingInterceptor,
      displayProvider: displayProvider,
      overlayPresenter: failOverlay,
      scheduler: scheduler
    )
    failCoordinator.startCleaning()
    #expect(failCoordinator.state == .completed(.permissionDenied))
    #expect(failOverlay.showCount == 0)

    let interruptInterceptor = MockScreenCleaningInterceptor()
    let interruptOverlay = SpyScreenCleaningOverlayPresenter()
    let interruptCoordinator = ScreenCleaningCoordinator(
      permissionProvider: permissions,
      interceptor: interruptInterceptor,
      displayProvider: displayProvider,
      overlayPresenter: interruptOverlay,
      scheduler: scheduler
    )
    interruptCoordinator.startCleaning()
    interruptInterceptor.simulateTapInterrupted(.tapDisabledBySystem)
    #expect(interruptCoordinator.state == .completed(.tapDisabledBySystem))
    #expect(!interruptInterceptor.isActive)
    #expect(interruptOverlay.hideCount == 1)

    verifyEscapeTrackerAndEmergencyTeardown()
  }

  /// 验证旧会话 1 延迟到达的看门狗回调受代际号隔离，绝不会误停已启动的会话 2 输入拦截器。
  @Test("Stale watchdog from Session 1 never stops Session 2 active EventTap")
  @MainActor
  func staleWatchdogFromSessionOneDoesNotStopSessionTwo() throws {
    let permissions = StubScreenCleaningPermissionProvider(
      accessibilityGranted: true,
      inputMonitoringGranted: true
    )
    let interceptor = MockScreenCleaningInterceptor()
    let displayProvider = MockScreenCleaningDisplayProvider(displays: [Self.primaryDisplay])
    let overlay = SpyScreenCleaningOverlayPresenter()
    let scheduler = VirtualScreenCleaningScheduler()

    let coordinator = ScreenCleaningCoordinator(
      permissionProvider: permissions,
      interceptor: interceptor,
      displayProvider: displayProvider,
      overlayPresenter: overlay,
      scheduler: scheduler
    )

    coordinator.startCleaning(preset: .oneMinute)
    let staleWatchdog1 = try #require(scheduler.lastWatchdogHandler)

    coordinator.stopCleaning(reason: .manualCancelled)
    coordinator.startCleaning(preset: .twoMinutes)
    let stopsBeforeStale = interceptor.stopCallCount
    let hidesBeforeStale = overlay.hideCount

    staleWatchdog1()

    #expect(coordinator.isActive)
    #expect(interceptor.isActive)
    #expect(interceptor.stopCallCount == stopsBeforeStale)
    #expect(overlay.hideCount == hidesBeforeStale)

    scheduler.advance(by: 120.0)
    #expect(!coordinator.isActive)
    #expect(coordinator.state == .completed(.countdownExpired))
    #expect(!interceptor.isActive)
  }

  /// 验证启动瞬间权限被撤销导致 tapCreate 失败时会刷新权限状态并安全落盘至 permissionRequired。
  @Test("tapCreate failure with revoked permissions refreshes status to permissionRequired")
  @MainActor
  func tapCreateFailureRefreshesRevokedPermissionsToPermissionRequired() {
    let permissions = StubScreenCleaningPermissionProvider(
      accessibilityGranted: true,
      inputMonitoringGranted: true
    )
    let interceptor = MockScreenCleaningInterceptor()
    interceptor.setShouldFailOnStart(true)
    interceptor.setOnStartAttempt {
      permissions.setPermissions(accessibility: false, inputMonitoring: true)
    }
    let displayProvider = MockScreenCleaningDisplayProvider(displays: [Self.primaryDisplay])
    let overlay = SpyScreenCleaningOverlayPresenter()
    let scheduler = VirtualScreenCleaningScheduler()

    let coordinator = ScreenCleaningCoordinator(
      permissionProvider: permissions,
      interceptor: interceptor,
      displayProvider: displayProvider,
      overlayPresenter: overlay,
      scheduler: scheduler
    )

    coordinator.startCleaning()
    let expectedStatus = ScreenCleaningPermissionStatus(
      accessibilityGranted: false,
      inputMonitoringGranted: true
    )
    #expect(!coordinator.isActive)
    #expect(coordinator.permissionStatus == expectedStatus)
    #expect(coordinator.state == .permissionRequired(expectedStatus))
    #expect(!interceptor.isActive)
    #expect(overlay.showCount == 0)
  }

  /// 验证 Esc 自动连发忽略、系统禁用中断判定与全局紧急销毁注册表同步释放。
  private func verifyEscapeTrackerAndEmergencyTeardown() {
    var tracker = ScreenCleaningEscapeKeyTracker()
    #expect(
      tracker.process(eventType: .keyDown, keyCode: 53, isAutoRepeat: false)
        == .escapeHoldChanged(true)
    )
    #expect(tracker.isEscapeHeld)
    #expect(tracker.process(eventType: .keyDown, keyCode: 53, isAutoRepeat: true) == .suppress)
    #expect(tracker.isEscapeHeld)
    #expect(tracker.process(eventType: .keyDown, keyCode: 0, isAutoRepeat: false) == .suppress)
    #expect(tracker.isEscapeHeld)
    #expect(
      tracker.process(eventType: .keyUp, keyCode: 53, isAutoRepeat: false)
        == .escapeHoldChanged(false)
    )
    #expect(!tracker.isEscapeHeld)
    #expect(
      tracker.process(eventType: .tapDisabledByTimeout, keyCode: 0, isAutoRepeat: false)
        == .interrupted(.tapDisabledBySystem)
    )
    #expect(
      tracker.process(eventType: .tapDisabledByUserInput, keyCode: 0, isAutoRepeat: false)
        == .interrupted(.tapDisabledBySystem)
    )

    let recorder = EventSequenceRecorder()
    _ = ScreenCleaningEmergencyTeardownRegistry.shared.register {
      recorder.record("emergency.teardown")
    }
    ScreenCleaningEmergencyTeardownRegistry.shared.teardownAllSync()
    #expect(recorder.events == ["emergency.teardown"])
  }

  /// 验证系统休眠或锁屏通知会立即释放 EventTap、隐藏蒙层并清理生命周期观察者，同时连续单调时钟返回有效正值。
  @Test(
    "System sleep/lock immediately releases EventTap and SystemScreenCleaningScheduler uses continuous clock"
  )
  @MainActor
  func systemSleepOrLockImmediatelyTearsDownAndContinuousClockAdvances() {
    let permissions = StubScreenCleaningPermissionProvider(
      accessibilityGranted: true,
      inputMonitoringGranted: true
    )
    let interceptor = MockScreenCleaningInterceptor()
    let displayProvider = MockScreenCleaningDisplayProvider(displays: [Self.primaryDisplay])
    let overlay = SpyScreenCleaningOverlayPresenter()
    let scheduler = VirtualScreenCleaningScheduler()
    let lifecycle = MockScreenCleaningLifecycleObserver()

    let coordinator = ScreenCleaningCoordinator(
      permissionProvider: permissions,
      interceptor: interceptor,
      displayProvider: displayProvider,
      overlayPresenter: overlay,
      scheduler: scheduler,
      lifecycleObserver: lifecycle
    )

    coordinator.startCleaning(preset: .fiveMinutes)
    #expect(coordinator.isActive)
    #expect(lifecycle.activeObserverCount == 1)

    lifecycle.simulateSystemInterruption()
    #expect(!coordinator.isActive)
    #expect(coordinator.state == .completed(.tapDisabledBySystem))
    #expect(!interceptor.isActive)
    #expect(overlay.hideCount == 1)
    #expect(lifecycle.activeObserverCount == 0)

    let systemScheduler = SystemScreenCleaningScheduler()
    let t1 = systemScheduler.now()
    let t2 = systemScheduler.now()
    #expect(t1 > 0)
    #expect(t2 >= t1)
  }
}
