// 实现屏幕清洁模式的防死锁 CGEventTap 输入拦截器、Esc 长按追踪器、系统权限探测与进程退出紧急销毁注册表。

import AppKit
import ApplicationServices
import CoreGraphics
import Darwin
import Foundation

/// 抽象屏幕清洁模式的底层键盘与指针事件拦截生命周期，便于测试注入无副作用替身。
public protocol ScreenCleaningInputInterceptor: AnyObject, Sendable {
  var isActive: Bool { get }

  /// 启动事件拦截并注册 Esc 长按状态变更与系统强制中断回调。
  func start(
    onEscapeHoldStateChanged: @escaping @Sendable (Bool) -> Void,
    onTapInterrupted: @escaping @Sendable (ScreenCleaningEndReason) -> Void
  ) throws

  /// 幂等地停用并销毁事件拦截通道以立即恢复宿主机键鼠输入。
  func stop()
}

/// 描述单次事件回调经 Esc 状态机判定后应执行的拦截或状态转移指令。
public enum ScreenCleaningEventDecision: Equatable, Sendable {
  case suppress
  case escapeHoldChanged(Bool)
  case interrupted(ScreenCleaningEndReason)
}

/// 追踪 Esc 按下与抬起边沿并忽略键盘自动连发重置的纯状态判定器。
public struct ScreenCleaningEscapeKeyTracker: Equatable, Sendable {
  public static let escapeKeyCode: Int64 = 53  // macOS 虚拟键盘 Esc 键码

  public private(set) var isEscapeHeld: Bool = false

  /// 初始化默认未按住状态的 Esc 长按追踪器。
  public init() {}

  /// 依据事件类型、键码与自动连发标记判定本次输入事件的处理策略。
  public mutating func process(
    eventType: CGEventType,
    keyCode: Int64,
    isAutoRepeat: Bool
  ) -> ScreenCleaningEventDecision {
    if eventType == .tapDisabledByTimeout || eventType == .tapDisabledByUserInput {
      isEscapeHeld = false
      return .interrupted(.tapDisabledBySystem)
    }

    if eventType == .keyDown && keyCode == Self.escapeKeyCode {
      if isAutoRepeat || isEscapeHeld {
        return .suppress
      }
      isEscapeHeld = true
      return .escapeHoldChanged(true)
    }

    if eventType == .keyUp && keyCode == Self.escapeKeyCode {
      if !isEscapeHeld {
        return .suppress
      }
      isEscapeHeld = false
      return .escapeHoldChanged(false)
    }

    return .suppress
  }

  /// 将 Esc 按住状态重置为未按住。
  public mutating func reset() {
    isEscapeHeld = false
  }
}

/// 管理进程退出与终止信号触发时全局活跃 EventTap 紧急释放钩子的线程安全注册表。
final class ScreenCleaningEmergencyTeardownRegistry: @unchecked Sendable {
  static let shared = ScreenCleaningEmergencyTeardownRegistry()  // 全局共享的进程级 EventTap 紧急销毁注册表

  /// 保存活跃销毁闭包及已安装系统信号监听源的受锁内部状态。
  private struct State {
    var handlers: [UUID: @Sendable () -> Void] = [:]
    var atexitInstalled = false
    var sigtermSource: (any DispatchSourceSignal)?
    var sigintSource: (any DispatchSourceSignal)?
  }

  private let lock = NSLock()
  private var state = State()

  /// 初始化全局紧急销毁注册表。
  private init() {}

  /// 注册单个活跃 EventTap 的同步销毁闭包并在首个活跃项注册时挂接退出保护钩子。
  func register(handler: @escaping @Sendable () -> Void) -> UUID {
    let id = UUID()
    lock.withLock {
      state.handlers[id] = handler
      if !state.atexitInstalled {
        state.atexitInstalled = true
        atexit {
          ScreenCleaningEmergencyTeardownRegistry.shared.teardownAllSync()
        }
      }
      if state.handlers.count == 1 {
        installSignalGuardsLocked()
      }
    }
    return id
  }

  /// 注销指定标识符的销毁闭包并在全部活跃拦截器清空后恢复默认信号行为。
  func unregister(id: UUID) {
    lock.withLock {
      state.handlers.removeValue(forKey: id)
      if state.handlers.isEmpty && hasInstalledSignalGuardsLocked() {
        restoreDefaultSignalsLocked()
      }
    }
  }

  /// 同步触发并清空全部已登记 EventTap 的紧急销毁回调。
  func teardownAllSync() {
    let snapshot: [@Sendable () -> Void] = lock.withLock {
      let current = Array(state.handlers.values)
      state.handlers.removeAll()
      return current
    }
    for handler in snapshot {
      handler()
    }
    lock.withLock {
      if state.handlers.isEmpty && hasInstalledSignalGuardsLocked() {
        restoreDefaultSignalsLocked()
      }
    }
  }

  /// 判断当前是否已安装进程级信号拦截源。
  private func hasInstalledSignalGuardsLocked() -> Bool {
    state.sigtermSource != nil || state.sigintSource != nil
  }

  /// 在持锁状态下为终止与中断信号安装异步安全的释放与透传监听器。
  private func installSignalGuardsLocked() {
    state.sigtermSource = makeSignalGuard(for: SIGTERM)
    state.sigintSource = makeSignalGuard(for: SIGINT)
  }

  /// 在持锁状态下取消信号监听源并将进程信号处理恢复为系统默认行为。
  private func restoreDefaultSignalsLocked() {
    state.sigtermSource?.cancel()
    state.sigtermSource = nil
    state.sigintSource?.cancel()
    state.sigintSource = nil
    Darwin.signal(SIGTERM, SIG_DFL)
    Darwin.signal(SIGINT, SIG_DFL)
  }

  /// 为单个 POSIX 信号创建先销毁 EventTap 再向进程重发默认信号的调度源。
  private func makeSignalGuard(for signalNumber: Int32) -> any DispatchSourceSignal {
    Darwin.signal(signalNumber, SIG_IGN)
    let source = DispatchSource.makeSignalSource(
      signal: signalNumber,
      queue: DispatchQueue.global(qos: .userInteractive)
    )
    source.setEventHandler {
      ScreenCleaningEmergencyTeardownRegistry.shared.teardownAllSync()
      Darwin.signal(signalNumber, SIG_DFL)
      Darwin.raise(signalNumber)
    }
    source.resume()
    return source
  }
}

/// 桥接 C 函数指针回调与 Swift 实例状态并确保回调期间内存安全的隔离上下文。
private final class EventTapCallbackBridge: @unchecked Sendable {
  /// 保存桥接器内部回调闭包、活跃标记与 Esc 状态机的受锁结构。
  private struct State {
    var isInvalidated = false
    var tracker = ScreenCleaningEscapeKeyTracker()
    var machPort: CFMachPort?
    var onEscapeHoldStateChanged: (@Sendable (Bool) -> Void)?
    var onTapInterrupted: (@Sendable (ScreenCleaningEndReason) -> Void)?
  }

  private let lock = NSLock()
  private var state: State
  private weak var owner: CGEventTapInputInterceptor?
  private let tapEnableAction: @Sendable (CFMachPort, Bool) -> Void

  /// 使用宿主拦截器、事件回调闭包与端口启用钩子初始化 C 回调安全桥接上下文。
  init(
    owner: CGEventTapInputInterceptor,
    onEscapeHoldStateChanged: @escaping @Sendable (Bool) -> Void,
    onTapInterrupted: @escaping @Sendable (ScreenCleaningEndReason) -> Void,
    tapEnableAction: @escaping @Sendable (CFMachPort, Bool) -> Void = {
      CGEvent.tapEnable(tap: $0, enable: $1)
    }
  ) {
    self.owner = owner
    self.tapEnableAction = tapEnableAction
    self.state = State(
      onEscapeHoldStateChanged: onEscapeHoldStateChanged,
      onTapInterrupted: onTapInterrupted
    )
  }

  /// 绑定已创建的事件拦截端口句柄供系统禁用时即时放行使用。
  func attach(port: CFMachPort) {
    lock.withLock {
      state.machPort = port
    }
  }

  /// 标记桥接器已失效并清空全部回调引用以防销毁后滞后触发。
  func invalidate() {
    lock.withLock {
      state.isInvalidated = true
      state.machPort = nil
      state.tracker.reset()
      state.onEscapeHoldStateChanged = nil
      state.onTapInterrupted = nil
    }
  }

  /// 在事件拦截回调中分发 Esc 长按检测、系统禁用快速放行与常规输入屏蔽。
  func handle(type: CGEventType, event: CGEvent) -> Unmanaged<CGEvent>? {
    let isKeyEvent = type == .keyDown || type == .keyUp
    let keyCode: Int64 = isKeyEvent ? event.getIntegerValueField(.keyboardEventKeycode) : 0
    let isAutoRepeat =
      isKeyEvent ? event.getIntegerValueField(.keyboardEventAutorepeat) != 0 : false

    let outcome:
      (
        passThrough: Bool,
        portToDisable: CFMachPort?,
        escapeCallback: (@Sendable (Bool) -> Void)?,
        escapeHeld: Bool?,
        interruptedCallback: (@Sendable (ScreenCleaningEndReason) -> Void)?,
        interruptedReason: ScreenCleaningEndReason?
      ) = lock.withLock {
        guard !state.isInvalidated else {
          return (true, nil, nil, nil, nil, nil)
        }
        let decision = state.tracker.process(
          eventType: type,
          keyCode: keyCode,
          isAutoRepeat: isAutoRepeat
        )
        switch decision {
        case .suppress:
          return (false, nil, nil, nil, nil, nil)
        case .escapeHoldChanged(let held):
          return (false, nil, state.onEscapeHoldStateChanged, held, nil, nil)
        case .interrupted(let reason):
          let port = state.machPort
          let callback = state.onTapInterrupted
          state.isInvalidated = true
          state.machPort = nil
          state.onEscapeHoldStateChanged = nil
          state.onTapInterrupted = nil
          return (true, port, nil, nil, callback, reason)
        }
      }

    if let port = outcome.portToDisable {
      tapEnableAction(port, false)
    }

    if let escapeCallback = outcome.escapeCallback, let held = outcome.escapeHeld {
      DispatchQueue.main.async {
        escapeCallback(held)
      }
    }

    if let interruptedReason = outcome.interruptedReason {
      let ownerRef = owner
      let currentBridge = self
      let interruptedCallback = outcome.interruptedCallback
      DispatchQueue.main.async {
        ownerRef?.stopIfCurrent(bridge: currentBridge)
        interruptedCallback?(interruptedReason)
      }
    }

    return outcome.passThrough ? Unmanaged.passUnretained(event) : nil
  }
}

/// 封装待跨线程安全释放的桥接指针以规避主运行循环在途回调悬垂访问。
private struct DeferredBridgeReleaseBox: @unchecked Sendable {
  let pointer: UnsafeMutableRawPointer
  let bridge: EventTapCallbackBridge?

  /// 在主队列释放与 C 回调上下文配对的桥接对象引用。
  func release() {
    _ = bridge
    Unmanaged<EventTapCallbackBridge>.fromOpaque(pointer).release()
  }
}

/// 面向 macOS 会话层事件流的防死锁 CGEventTap 输入拦截器生产实现。
public final class CGEventTapInputInterceptor: ScreenCleaningInputInterceptor, @unchecked Sendable {
  public static let systemDefinedEventRawType: UInt64 = 14  // 系统媒体与亮度按键事件类型位
  public static let gestureEventRawTypes: [UInt64] = [  // 触控板手势、压感与直触事件类型位
    18, 19, 20, 29, 30, 31, 32, 33, 34, 37,
  ]

  public static let interceptedEventMask: CGEventMask = {  // 屏幕清洁模式需拦截的全部键鼠与手势事件掩码
    let standardTypes: [CGEventType] = [
      .keyDown,
      .keyUp,
      .flagsChanged,
      .leftMouseDown,
      .leftMouseUp,
      .leftMouseDragged,
      .rightMouseDown,
      .rightMouseUp,
      .rightMouseDragged,
      .otherMouseDown,
      .otherMouseUp,
      .otherMouseDragged,
      .mouseMoved,
      .scrollWheel,
      .tabletPointer,
      .tabletProximity,
    ]
    var mask: CGEventMask = 0
    for eventType in standardTypes {
      mask |= CGEventMask(1) << eventType.rawValue
    }
    mask |= CGEventMask(1) << systemDefinedEventRawType
    for rawType in gestureEventRawTypes {
      mask |= CGEventMask(1) << rawType
    }
    return mask
  }()

  /// 保存活跃 EventTap 端口、运行循环源、回调桥接指针与通知令牌的内部状态。
  private struct RuntimeState {
    var isActive = false
    var isStarting = false
    var stopRequestedDuringStart = false
    var machPort: CFMachPort?
    var runLoopSource: CFRunLoopSource?
    var bridge: EventTapCallbackBridge?
    var retainedBridgePointer: UnsafeMutableRawPointer?
    var terminationObserver: NSObjectProtocol?
    var emergencyRegistryID: UUID?
  }

  private let lock = NSLock()
  private var runtime = RuntimeState()
  private let portFactory: @Sendable (UnsafeMutableRawPointer) -> CFMachPort?
  private let sourceFactory: @Sendable (CFMachPort) -> CFRunLoopSource?
  private let tapEnableAction: @Sendable (CFMachPort, Bool) -> Void
  private let notificationCenter: NotificationCenter

  /// 初始化防死锁 CGEventTap 输入拦截器实例。
  public convenience init() {
    self.init(
      portFactory: Self.createEventTapPort(userInfo:),
      sourceFactory: { CFMachPortCreateRunLoopSource(kCFAllocatorDefault, $0, 0) },
      tapEnableAction: { CGEvent.tapEnable(tap: $0, enable: $1) },
      notificationCenter: .default
    )
  }

  /// 供内部测试注入模拟端口、运行循环源、启用钩子与通知中心的拦截器构造器。
  init(
    portFactory: @escaping @Sendable (UnsafeMutableRawPointer) -> CFMachPort?,
    sourceFactory: @escaping @Sendable (CFMachPort) -> CFRunLoopSource? = {
      CFMachPortCreateRunLoopSource(kCFAllocatorDefault, $0, 0)
    },
    tapEnableAction: @escaping @Sendable (CFMachPort, Bool) -> Void = {
      CGEvent.tapEnable(tap: $0, enable: $1)
    },
    notificationCenter: NotificationCenter = .default
  ) {
    self.portFactory = portFactory
    self.sourceFactory = sourceFactory
    self.tapEnableAction = tapEnableAction
    self.notificationCenter = notificationCenter
  }

  deinit {
    stop()
  }

  public var isActive: Bool {
    lock.withLock { runtime.isActive }
  }

  /// 创建并激活会话级 CGEventTap、挂载主运行循环与进程退出保护钩子。
  public func start(
    onEscapeHoldStateChanged: @escaping @Sendable (Bool) -> Void,
    onTapInterrupted: @escaping @Sendable (ScreenCleaningEndReason) -> Void
  ) throws {
    let reserved = lock.withLock { () -> Bool in
      guard !runtime.isActive && !runtime.isStarting else { return false }
      runtime.isStarting = true
      runtime.stopRequestedDuringStart = false
      return true
    }
    guard reserved else {
      throw ScreenCleaningError.alreadyActive
    }

    let bridge = EventTapCallbackBridge(
      owner: self,
      onEscapeHoldStateChanged: onEscapeHoldStateChanged,
      onTapInterrupted: onTapInterrupted,
      tapEnableAction: tapEnableAction
    )
    let userInfo = Unmanaged.passRetained(bridge).toOpaque()

    guard let port = portFactory(userInfo) else {
      clearStartingFlag()
      Unmanaged<EventTapCallbackBridge>.fromOpaque(userInfo).release()
      throw ScreenCleaningError.eventTapCreationFailed
    }

    guard let source = sourceFactory(port) else {
      clearStartingFlag()
      tapEnableAction(port, false)
      CFMachPortInvalidate(port)
      Unmanaged<EventTapCallbackBridge>.fromOpaque(userInfo).release()
      throw ScreenCleaningError.eventTapCreationFailed
    }

    bridge.attach(port: port)
    CFRunLoopAddSource(CFRunLoopGetMain(), source, .commonModes)
    tapEnableAction(port, true)
    CFRunLoopWakeUp(CFRunLoopGetMain())

    let terminationObserver = notificationCenter.addObserver(
      forName: NSApplication.willTerminateNotification,
      object: nil,
      queue: nil
    ) { [weak self] _ in
      self?.stop()
    }

    let emergencyID = ScreenCleaningEmergencyTeardownRegistry.shared.register { [weak self] in
      self?.stop()
    }

    let candidate = RuntimeState(
      isActive: true,
      isStarting: false,
      stopRequestedDuringStart: false,
      machPort: port,
      runLoopSource: source,
      bridge: bridge,
      retainedBridgePointer: userInfo,
      terminationObserver: terminationObserver,
      emergencyRegistryID: emergencyID
    )

    let committed = lock.withLock { () -> Bool in
      if runtime.stopRequestedDuringStart {
        runtime = RuntimeState()
        return false
      }
      runtime = candidate
      return true
    }

    if !committed {
      teardownRuntime(candidate)
    }
  }

  /// 幂等禁用事件拦截端口、移除主运行循环源、失效端口并注销全部退出保护钩子。
  public func stop() {
    let tornDown: RuntimeState = lock.withLock {
      if runtime.isStarting {
        runtime.stopRequestedDuringStart = true
      }
      let snapshot = runtime
      runtime.isActive = false
      runtime.machPort = nil
      runtime.runLoopSource = nil
      runtime.bridge = nil
      runtime.retainedBridgePointer = nil
      runtime.terminationObserver = nil
      runtime.emergencyRegistryID = nil
      return snapshot
    }
    teardownRuntime(tornDown)
  }

  /// 仅当当前活跃回调桥接器仍为指定实例时才执行停用，防止旧会话中断回调误杀新会话。
  fileprivate func stopIfCurrent(bridge targetBridge: EventTapCallbackBridge) {
    let tornDown: RuntimeState? = lock.withLock {
      guard let activeBridge = runtime.bridge, activeBridge === targetBridge else {
        return nil
      }
      let snapshot = runtime
      runtime = RuntimeState()
      return snapshot
    }
    if let tornDown {
      teardownRuntime(tornDown)
    }
  }

  /// 供内部测试通过当前活跃回调桥接器派发合成事件并返回是否放行（true 表示放行）。
  func dispatchSyntheticEvent(type: CGEventType, event: CGEvent) -> Bool {
    let activeBridge = lock.withLock { runtime.bridge }
    guard let activeBridge else { return true }
    return activeBridge.handle(type: type, event: event) != nil
  }

  /// 清除启动中的占位标记以允许后续重试启动。
  private func clearStartingFlag() {
    lock.withLock {
      runtime.isStarting = false
      runtime.stopRequestedDuringStart = false
    }
  }

  /// 同步释放拦截端口与运行循环源，并在跨线程调用时将桥接上下文释放延后至主队列。
  private func teardownRuntime(_ tornDown: RuntimeState) {
    tornDown.bridge?.invalidate()

    if let port = tornDown.machPort {
      tapEnableAction(port, false)
    }

    if let source = tornDown.runLoopSource {
      let mainRunLoop = CFRunLoopGetMain()
      CFRunLoopRemoveSource(mainRunLoop, source, .commonModes)
      CFRunLoopWakeUp(mainRunLoop)
    }

    if let port = tornDown.machPort {
      CFMachPortInvalidate(port)
    }

    if let observer = tornDown.terminationObserver {
      notificationCenter.removeObserver(observer)
    }

    if let registryID = tornDown.emergencyRegistryID {
      ScreenCleaningEmergencyTeardownRegistry.shared.unregister(id: registryID)
    }

    if let pointer = tornDown.retainedBridgePointer {
      let releaseBox = DeferredBridgeReleaseBox(pointer: pointer, bridge: tornDown.bridge)
      if Thread.isMainThread {
        releaseBox.release()
      } else {
        DispatchQueue.main.async {
          releaseBox.release()
        }
      }
    }
  }

  /// 创建挂载指定回调桥接上下文指针的会话级 CGEventTap 端口句柄。
  private static func createEventTapPort(userInfo: UnsafeMutableRawPointer) -> CFMachPort? {
    CGEvent.tapCreate(
      tap: .cgSessionEventTap,
      place: .headInsertEventTap,
      options: .defaultTap,
      eventsOfInterest: interceptedEventMask,
      callback: { _, type, event, rawUserInfo in
        guard let rawUserInfo else {
          return Unmanaged.passUnretained(event)
        }
        let callbackBridge = Unmanaged<EventTapCallbackBridge>.fromOpaque(rawUserInfo)
          .takeUnretainedValue()
        return callbackBridge.handle(type: type, event: event)
      },
      userInfo: userInfo
    )
  }
}
