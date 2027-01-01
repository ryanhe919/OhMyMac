// 覆盖屏幕清洁事件拦截器、防死锁注册表、系统权限/时钟/显示器/休眠服务与模型边界的正负例测试。

import AppKit
import CoreGraphics
import Foundation
import Synchronization
import Testing

@testable import OhMyMacCore

/// 创建进程内无副作用虚拟 CFMachPort 供 CGEventTapInputInterceptor 生命周期测试使用。
private func makeDummyMachPort() -> CFMachPort? {
  var context = CFMachPortContext(
    version: 0,
    info: nil,
    retain: nil,
    release: nil,
    copyDescription: nil
  )
  return CFMachPortCreate(kCFAllocatorDefault, { _, _, _, _ in }, &context, nil)
}

/// 覆盖屏幕清洁 EventTap、系统服务、权限深链与模型协调器边界的单元测试套件。
@Suite("CoreCov: Screen Cleaning EventTap, System Services & Models", .serialized)
struct CoreCovScreenAndHostTests {
  /// 验证 CGEventTapInputInterceptor 成功启动、防重入、合成 Esc 与系统禁用事件分发、退出通知及跨线程停用。
  @Test("CGEventTapInputInterceptor handles start, synthetic events, interruption, and teardown")
  func cgEventTapInterceptorFullLifecycleAndEvents() async throws {
    #expect(CGEventTapInputInterceptor.interceptedEventMask != 0)
    let center = NotificationCenter()
    let enableLog = Mutex<[Bool]>([])
    let interceptor = CGEventTapInputInterceptor(
      portFactory: { _ in makeDummyMachPort() },
      tapEnableAction: { _, enabled in enableLog.withLock { $0.append(enabled) } },
      notificationCenter: center
    )

    let escapeEvents = Mutex<[Bool]>([])
    let interruptReasons = Mutex<[ScreenCleaningEndReason]>([])
    let interruptContinuation = Mutex<CheckedContinuation<Void, Never>?>(nil)
    try interceptor.start(
      onEscapeHoldStateChanged: { held in escapeEvents.withLock { $0.append(held) } },
      onTapInterrupted: { reason in
        interruptReasons.withLock { $0.append(reason) }
        let cont = interruptContinuation.withLock { current -> CheckedContinuation<Void, Never>? in
          let old = current
          current = nil
          return old
        }
        cont?.resume()
      }
    )
    #expect(interceptor.isActive)

    #expect(throws: ScreenCleaningError.alreadyActive) {
      try interceptor.start(onEscapeHoldStateChanged: { _ in }, onTapInterrupted: { _ in })
    }

    let escDown = try #require(CGEvent(keyboardEventSource: nil, virtualKey: 53, keyDown: true))
    #expect(!interceptor.dispatchSyntheticEvent(type: .keyDown, event: escDown))

    let escRepeat = try #require(CGEvent(keyboardEventSource: nil, virtualKey: 53, keyDown: true))
    escRepeat.setIntegerValueField(.keyboardEventAutorepeat, value: 1)
    #expect(!interceptor.dispatchSyntheticEvent(type: .keyDown, event: escRepeat))

    let otherKey = try #require(CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: true))
    #expect(!interceptor.dispatchSyntheticEvent(type: .keyDown, event: otherKey))

    let escUp = try #require(CGEvent(keyboardEventSource: nil, virtualKey: 53, keyDown: false))
    #expect(!interceptor.dispatchSyntheticEvent(type: .keyUp, event: escUp))

    let disabledEvent = try #require(
      CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: false)
    )
    await withCheckedContinuation { continuation in
      let alreadyArrived = interruptReasons.withLock { !$0.isEmpty }
      if alreadyArrived {
        continuation.resume()
        return
      }
      interruptContinuation.withLock { $0 = continuation }
      #expect(interceptor.dispatchSyntheticEvent(type: .tapDisabledByTimeout, event: disabledEvent))
      #expect(interceptor.dispatchSyntheticEvent(type: .keyDown, event: escDown))
    }
    #expect(escapeEvents.withLock { $0 } == [true, false])
    #expect(interruptReasons.withLock { $0 } == [.tapDisabledBySystem])
    #expect(!interceptor.isActive)

    try interceptor.start(onEscapeHoldStateChanged: { _ in }, onTapInterrupted: { _ in })
    #expect(interceptor.isActive)
    center.post(name: NSApplication.willTerminateNotification, object: nil)
    #expect(!interceptor.isActive)

    try interceptor.start(onEscapeHoldStateChanged: { _ in }, onTapInterrupted: { _ in })
    await Task.detached {
      interceptor.stop()
    }.value
    #expect(!interceptor.isActive)
    #expect(enableLog.withLock { $0 }.contains(true))
    #expect(enableLog.withLock { $0 }.contains(false))
  }

  /// 验证 CGEventTapInputInterceptor 在端口创建失败、RunLoop 源失败及启动中并发 stop 时正确回滚不泄漏。
  @Test("CGEventTapInputInterceptor rolls back on port failure, source failure, and mid-start stop")
  func cgEventTapInterceptorFailureAndMidStartStopPaths() throws {
    let nilPortInterceptor = CGEventTapInputInterceptor(portFactory: { _ in nil })
    #expect(throws: ScreenCleaningError.eventTapCreationFailed) {
      try nilPortInterceptor.start(onEscapeHoldStateChanged: { _ in }, onTapInterrupted: { _ in })
    }
    #expect(!nilPortInterceptor.isActive)

    let nilSourceInterceptor = CGEventTapInputInterceptor(
      portFactory: { _ in makeDummyMachPort() },
      sourceFactory: { _ in nil },
      tapEnableAction: { _, _ in }
    )
    #expect(throws: ScreenCleaningError.eventTapCreationFailed) {
      try nilSourceInterceptor.start(onEscapeHoldStateChanged: { _ in }, onTapInterrupted: { _ in })
    }
    #expect(!nilSourceInterceptor.isActive)

    let box = Mutex<CGEventTapInputInterceptor?>(nil)
    let racedInterceptor = CGEventTapInputInterceptor(
      portFactory: { _ in
        box.withLock { $0 }?.stop()
        return makeDummyMachPort()
      },
      tapEnableAction: { _, _ in }
    )
    box.withLock { $0 = racedInterceptor }
    try racedInterceptor.start(onEscapeHoldStateChanged: { _ in }, onTapInterrupted: { _ in })
    #expect(!racedInterceptor.isActive)
    box.withLock { $0 = nil }

    var tracker = ScreenCleaningEscapeKeyTracker()
    #expect(tracker.process(eventType: .keyUp, keyCode: 53, isAutoRepeat: false) == .suppress)
    #expect(
      tracker.process(eventType: .keyDown, keyCode: 53, isAutoRepeat: false)
        == .escapeHoldChanged(true)
    )
    tracker.reset()
    #expect(!tracker.isEscapeHeld)

    let regCount = Mutex(0)
    let id1 = ScreenCleaningEmergencyTeardownRegistry.shared.register {
      regCount.withLock { $0 += 1 }
    }
    let id2 = ScreenCleaningEmergencyTeardownRegistry.shared.register {
      regCount.withLock { $0 += 1 }
    }
    ScreenCleaningEmergencyTeardownRegistry.shared.unregister(id: id1)
    ScreenCleaningEmergencyTeardownRegistry.shared.unregister(id: id2)
    #expect(regCount.withLock { $0 } == 0)
  }

  /// 验证原生定时器调度器、多显示器观察器、系统休眠锁屏观察器与权限深链回退分支。
  @Test(
    "ScreenCleaningSystemServices exercises timers, display/lifecycle observers, and permissions")
  @MainActor
  func screenCleaningSystemServicesFullCoverage() async {
    let scheduler = SystemScreenCleaningScheduler()
    let tickCount = Mutex(0)
    await withCheckedContinuation { continuation in
      let holder = Mutex<(any ScreenCleaningCancellable)?>(nil)
      let handle = scheduler.scheduleMainRepeating(interval: 0.01) {
        let next = tickCount.withLock { value -> Int in
          value += 1
          return value
        }
        if next == 1 {
          holder.withLock { $0 }?.cancel()
          continuation.resume()
        }
      }
      holder.withLock { $0 = handle }
    }
    #expect(tickCount.withLock { $0 } >= 1)

    await withCheckedContinuation { continuation in
      let holder = Mutex<(any ScreenCleaningCancellable)?>(nil)
      let watchdog = scheduler.scheduleWatchdog(delay: 0.01) {
        holder.withLock { $0 = nil }
        continuation.resume()
      }
      holder.withLock { $0 = watchdog }
    }

    let displayProvider = MacOSScreenCleaningDisplayProvider()
    _ = displayProvider.currentDisplays()
    var displayChanged = 0
    let displayToken = displayProvider.observeDisplayChanges { displayChanged += 1 }
    NotificationCenter.default.post(
      name: NSApplication.didChangeScreenParametersNotification, object: nil
    )
    #expect(displayChanged == 1)
    displayProvider.stopObserving(displayToken)
    NotificationCenter.default.post(
      name: NSApplication.didChangeScreenParametersNotification, object: nil
    )
    #expect(displayChanged == 1)

    let wsCenter = NotificationCenter()
    let distCenter = NotificationCenter()
    let lifecycle = MacOSScreenCleaningLifecycleObserver(
      workspaceCenter: wsCenter,
      distributedCenter: distCenter
    )
    var interruptHits = 0
    let tokens = lifecycle.observeSystemInterruptions { interruptHits += 1 }
    wsCenter.post(name: NSWorkspace.willSleepNotification, object: nil)
    wsCenter.post(name: NSWorkspace.sessionDidResignActiveNotification, object: nil)
    distCenter.post(
      name: MacOSScreenCleaningLifecycleObserver.screenLockedNotification, object: nil)
    #expect(interruptHits == 3)
    lifecycle.stopObserving(tokens)
    wsCenter.post(name: NSWorkspace.willSleepNotification, object: nil)
    #expect(interruptHits == 3)

    let openedURLs = Mutex<[URL]>([])
    let promptCalls = Mutex(0)
    let primaryFailsProvider = MacOSScreenCleaningPermissionProvider(
      checkAccessibility: { true },
      checkInputMonitoring: { false },
      promptAccessibility: { _ in promptCalls.withLock { $0 += 1 } },
      requestInputMonitoring: { true },
      openSettingsURL: { url in
        openedURLs.withLock { $0.append(url) }
        return false
      }
    )
    let status = primaryFailsProvider.currentStatus()
    #expect(status.accessibilityGranted && !status.inputMonitoringGranted)
    primaryFailsProvider.requestAccessibilityPermission()
    #expect(promptCalls.withLock { $0 } == 1)
    #expect(primaryFailsProvider.requestInputMonitoringPermission())
    primaryFailsProvider.openAccessibilitySettings()
    primaryFailsProvider.openInputMonitoringSettings()
    #expect(openedURLs.withLock { $0 }.count == 4)

    let primaryOkURLs = Mutex<[URL]>([])
    let primaryOkProvider = MacOSScreenCleaningPermissionProvider(
      checkAccessibility: { true },
      checkInputMonitoring: { true },
      promptAccessibility: { _ in },
      requestInputMonitoring: { true },
      openSettingsURL: { url in
        primaryOkURLs.withLock { $0.append(url) }
        return true
      }
    )
    primaryOkProvider.openAccessibilitySettings()
    primaryOkProvider.openInputMonitoringSettings()
    #expect(primaryOkURLs.withLock { $0 }.count == 2)
  }

  /// 验证屏幕清洁模型全部枚举本地化文案、边界钳制与协调器边缘路径。
  @Test("ScreenCleaningModels localization, clamping, and coordinator edge paths")
  @MainActor
  func screenCleaningModelsAndCoordinatorEdges() async {
    for preset in ScreenCleaningDurationPreset.allCases {
      #expect(preset.id == preset.rawValue)
      let zh = LocalizationStore.shared.withTemporaryLanguage(.chineseSimplified) {
        preset.displayName
      }
      let en = LocalizationStore.shared.withTemporaryLanguage(.english) { preset.displayName }
      #expect(!zh.isEmpty && !en.isEmpty)
    }

    let reasons: [ScreenCleaningEndReason] = [
      .countdownExpired, .holdEscapeUnlocked, .failsafeTriggered,
      .tapDisabledBySystem, .manualCancelled, .permissionDenied,
    ]
    for reason in reasons {
      let text = LocalizationStore.shared.withTemporaryLanguage(.english) {
        reason.localizedDescription
      }
      #expect(!text.isEmpty)
    }

    let errors: [ScreenCleaningError] = [
      .permissionDenied, .eventTapCreationFailed, .alreadyActive,
    ]
    for err in errors {
      #expect(err.errorDescription?.isEmpty == false)
    }

    let clamped = ScreenCleaningSessionSnapshot(
      durationSecs: 0,
      remainingSecs: 500,
      escapeHoldProgress: 1.8,
      displayCount: 0,
      isEventTapActive: true
    )
    #expect(clamped.durationSecs == 1)
    #expect(clamped.remainingSecs == 1)
    #expect(clamped.escapeHoldProgress == 1.0)
    #expect(clamped.escapeHoldPercent == 100)
    #expect(clamped.displayCount == 1)
    #expect(clamped.formattedRemainingTime == "00:01")

    let permissions = StubScreenCleaningPermissionProvider(
      accessibilityGranted: true,
      inputMonitoringGranted: true
    )
    let interceptor = MockScreenCleaningInterceptor()
    let displayProvider = MockScreenCleaningDisplayProvider(displays: [])
    let overlay = SpyScreenCleaningOverlayPresenter()
    let scheduler = VirtualScreenCleaningScheduler()
    let coordinator = ScreenCleaningCoordinator(
      permissionProvider: permissions,
      interceptor: interceptor,
      displayProvider: displayProvider,
      scheduler: scheduler
    )
    #expect(coordinator.connectedDisplayCount == 1)
    #expect(coordinator.activeSnapshot == nil)
    coordinator.attachOverlayPresenter(overlay)
    coordinator.stopCleaning()
    #expect(overlay.hideCount == 1)
    #expect(coordinator.state == .idle)

    coordinator.startCleaning(preset: .oneMinute)
    coordinator.resetToIdle()
    #expect(coordinator.isActive)
    interceptor.simulateEscapeHold(true)
    interceptor.simulateEscapeHold(true)
    await Task.detached {
      interceptor.simulateEscapeHold(false)
    }.value
    try? await Task.sleep(for: .milliseconds(20))
    coordinator.stopCleaning(reason: .manualCancelled)
    #expect(coordinator.state == .completed(.manualCancelled))
    coordinator.resetToIdle()
    #expect(coordinator.state == .idle)
  }
}
