// 完全磁盘访问权限双悬浮面板控制器，负责协调高亮蒙层、引导卡片与权限轮询。

import AppKit
import OhMyMacCore
import SwiftUI

/// 协调系统设置高亮蒙层与伴随引导面板生命周期的悬浮窗口控制器。
@MainActor
public final class FullDiskAccessCoachController {
  public static let shared = FullDiskAccessCoachController()  // 全局共享的悬浮权限引导控制器
  public nonisolated static let statusDidChangeNotification = Notification.Name(  // 权限变更通知名
    "dev.ohmymac.fdaCoach.statusDidChange"
  )
  public nonisolated static let statusUserInfoKey = "status"  // 权限状态变更通知载荷中的状态字典键名

  private let coachSize = CGSize(width: 356, height: 392)
  private let spotlightGlowPadding: CGFloat = 16

  private var session: FDACoachSession?
  private var coachPanel: NSPanel?
  private var spotlightPanel: NSPanel?
  private var trackingTask: Task<Void, Never>?
  private var statusObservers: [UUID: (FullDiskAccessStatus) -> Void] = [:]
  private var startStatusObservers: [(FullDiskAccessStatus) -> Void] = []
  private var canRelaunch: () -> Bool = { true }
  private var userDraggedCoachPanel = false
  private var lastAppliedCoachOrigin: CGPoint?

  /// 初始化悬浮权限引导控制器。
  init() {}

  public var isRunning: Bool {
    coachPanel != nil
  }

  /// 注册持久化权限状态变更监听回调并返回可用于显式注销的唯一标识。
  @discardableResult
  public func addStatusObserver(
    _ observer: @escaping (FullDiskAccessStatus) -> Void
  ) -> UUID {
    let id = UUID()
    statusObservers[id] = observer
    return id
  }

  /// 按唯一标识移除此前通过 addStatusObserver 注册的权限状态监听回调。
  public func removeStatusObserver(_ id: UUID) {
    statusObservers.removeValue(forKey: id)
  }

  /// 打开系统设置并启动完全磁盘访问权限悬浮引导流程，追加会话级状态回调而不覆盖既有观察者。
  public func start(
    canRelaunch: @escaping () -> Bool = { true },
    onStatusChanged: ((FullDiskAccessStatus) -> Void)? = nil
  ) {
    self.canRelaunch = canRelaunch
    if let onStatusChanged {
      startStatusObservers.append(onStatusChanged)
    }

    MacOSHostServices.openFullDiskAccessSettings()

    if let existingPanel = coachPanel, let existingSession = session {
      refreshStatus(for: existingSession)
      existingPanel.orderFrontRegardless()
      return
    }

    let initialStatus = MacOSHostServices.fullDiskAccessStatus()
    let newSession = FDACoachSession(
      fdaStatus: initialStatus,
      showSpotlightOverlay: true,
      isSystemSettingsVisible: true
    )
    self.session = newSession
    self.userDraggedCoachPanel = false
    self.lastAppliedCoachOrigin = nil

    setupPanels(for: newSession)
    startTrackingLoop()
  }

  /// 关闭悬浮引导面板并停止窗口跟踪与状态轮询。
  public func stop() {
    trackingTask?.cancel()
    trackingTask = nil

    spotlightPanel?.orderOut(nil)
    spotlightPanel?.close()
    spotlightPanel = nil

    coachPanel?.orderOut(nil)
    coachPanel?.close()
    coachPanel = nil

    session = nil
    startStatusObservers.removeAll()
  }

  /// 创建并展示高亮蒙层与引导卡片两个悬浮面板。
  private func setupPanels(for session: FDACoachSession) {
    self.spotlightPanel = makeSpotlightPanel(for: session)
    let coach = makeCoachPanel(for: session)
    coach.orderFrontRegardless()
    self.coachPanel = coach
  }

  /// 构建覆盖系统设置窗口的点击穿透高亮面板。
  private func makeSpotlightPanel(for session: FDACoachSession) -> NSPanel {
    let spotlight = NSPanel(
      contentRect: CGRect(x: 100, y: 100, width: 700, height: 500),
      styleMask: [.borderless, .nonactivatingPanel],
      backing: .buffered,
      defer: false
    )
    spotlight.isReleasedWhenClosed = false
    spotlight.level = .floating
    spotlight.backgroundColor = .clear
    spotlight.isOpaque = false
    spotlight.hasShadow = false
    spotlight.ignoresMouseEvents = true
    spotlight.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle]

    let spotlightHost = NSHostingView(
      rootView: SystemSettingsSpotlightOverlayView(
        session: session,
        glowPadding: spotlightGlowPadding
      )
    )
    spotlightHost.sizingOptions = []
    spotlight.contentView = spotlightHost
    return spotlight
  }

  /// 构建可交互的悬浮引导卡片面板。
  private func makeCoachPanel(for session: FDACoachSession) -> NSPanel {
    let initialScreen = NSScreen.main?.visibleFrame ?? CGRect(x: 0, y: 0, width: 1440, height: 900)
    let fallbackRect = CGRect(
      x: initialScreen.maxX - coachSize.width - 28,
      y: initialScreen.maxY - coachSize.height - 48,
      width: coachSize.width,
      height: coachSize.height
    )

    let coach = NSPanel(
      contentRect: fallbackRect,
      styleMask: [.borderless, .nonactivatingPanel],
      backing: .buffered,
      defer: false
    )
    coach.isReleasedWhenClosed = false
    coach.level = .floating
    coach.backgroundColor = .clear
    coach.isOpaque = false
    coach.hasShadow = true
    coach.isMovableByWindowBackground = true
    coach.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]

    let coachView = FullDiskAccessCoachCardView(
      session: session,
      onOpenSettings: {
        MacOSHostServices.openFullDiskAccessSettings()
      },
      onCheckNow: { [weak self] in
        guard let self, let current = self.session else { return }
        current.isCheckingStatus = true
        self.refreshStatus(for: current)
        Task { @MainActor in
          try? await Task.sleep(for: .milliseconds(250))
          current.isCheckingStatus = false
        }
      },
      onRelaunch: { [weak self] in
        guard self?.canRelaunch() ?? true else { return }
        MacOSHostServices.relaunchCurrentApp()
      },
      onClose: { [weak self] in
        self?.stop()
      }
    )
    .frame(width: coachSize.width)

    let coachHost = NSHostingView(rootView: coachView)
    coachHost.sizingOptions = [.intrinsicContentSize]
    coach.contentView = coachHost
    return coach
  }

  /// 启动定时循环以持续同步悬浮面板位置与权限授权状态。
  private func startTrackingLoop() {
    trackingTask?.cancel()
    trackingTask = Task { @MainActor [weak self] in
      var tickCount = 0
      while !Task.isCancelled {
        guard let self, let session = self.session else { break }

        self.syncWindowPositions(session: session)

        if tickCount % 5 == 0 {
          self.refreshStatus(for: session)
        }
        tickCount += 1

        try? await Task.sleep(for: .milliseconds(200))
      }
    }
  }

  /// 依据系统设置窗口几何状态更新高亮蒙层与引导面板位置。
  private func syncWindowPositions(session: FDACoachSession) {
    guard let coachPanel, let spotlightPanel else { return }

    if let lastOrigin = lastAppliedCoachOrigin {
      let currentOrigin = coachPanel.frame.origin
      if hypot(currentOrigin.x - lastOrigin.x, currentOrigin.y - lastOrigin.y) > 8 {
        userDraggedCoachPanel = true
      }
    }

    guard let settingsInfo = MacOSHostServices.systemSettingsWindowInfo() else {
      session.isSystemSettingsVisible = false
      spotlightPanel.orderOut(nil)
      return
    }

    session.isSystemSettingsVisible = true
    updateSpotlightOverlay(
      for: session, settingsInfo: settingsInfo, spotlightPanel: spotlightPanel
    )
    dockCoachPanelIfNeeded(for: session, settingsInfo: settingsInfo, coachPanel: coachPanel)
  }

  /// 更新系统设置高亮蒙层的可见性与窗口坐标。
  private func updateSpotlightOverlay(
    for session: FDACoachSession,
    settingsInfo: MacOSHostServices.SystemSettingsWindowInfo,
    spotlightPanel: NSPanel
  ) {
    if session.showSpotlightOverlay && settingsInfo.isFrontmost {
      let overlayFrame = settingsInfo.frame.insetBy(
        dx: -spotlightGlowPadding,
        dy: -spotlightGlowPadding
      )
      if spotlightPanel.frame != overlayFrame {
        spotlightPanel.setFrame(overlayFrame, display: true)
      }
      if !spotlightPanel.isVisible {
        spotlightPanel.orderFrontRegardless()
      }
    } else {
      spotlightPanel.orderOut(nil)
    }
  }

  /// 在用户未手动拖动的情况下将引导卡片停靠至系统设置窗口旁。
  private func dockCoachPanelIfNeeded(
    for session: FDACoachSession,
    settingsInfo: MacOSHostServices.SystemSettingsWindowInfo,
    coachPanel: NSPanel
  ) {
    guard !userDraggedCoachPanel else { return }
    let containingScreen =
      NSScreen.screens.first(where: {
        $0.frame.intersects(settingsInfo.frame)
      }) ?? NSScreen.main
    let visibleFrame =
      containingScreen?.visibleFrame ?? CGRect(x: 0, y: 0, width: 1440, height: 900)
    let fittingHeight = max(coachPanel.contentView?.fittingSize.height ?? coachSize.height, 260)
    let placement = MacOSHostServices.computeCoachDockPlacement(
      targetFrame: settingsInfo.frame,
      panelSize: CGSize(width: coachSize.width, height: fittingHeight),
      visibleScreenFrame: visibleFrame
    )
    session.dockEdge = placement.edge
    if coachPanel.frame != placement.frame {
      coachPanel.setFrame(placement.frame, display: true)
    }
    lastAppliedCoachOrigin = coachPanel.frame.origin
  }

  /// 刷新完全磁盘访问权限状态并在状态变化时触发回调。
  private func refreshStatus(for session: FDACoachSession) {
    let latest = MacOSHostServices.fullDiskAccessStatus()
    let wasGranted = session.fdaStatus.isGranted
    session.fdaStatus = latest
    if latest.isGranted && session.currentStep != .granted {
      session.currentStep = .granted
    } else if !latest.isGranted && session.currentStep == .granted {
      session.currentStep = session.guideSteps.first ?? .addApp
    }
    if latest.isGranted != wasGranted {
      notifyStatusObservers(latest)
    }
  }

  /// 向全部已注册观察者、会话级回调及通知中心广播最新的完全磁盘访问权限状态变更。
  func notifyStatusObservers(_ latest: FullDiskAccessStatus) {
    let persistentObservers = Array(statusObservers.values)
    let sessionObservers = startStatusObservers
    for observer in persistentObservers {
      observer(latest)
    }
    for observer in sessionObservers {
      observer(latest)
    }
    NotificationCenter.default.post(
      name: Self.statusDidChangeNotification,
      object: self,
      userInfo: [Self.statusUserInfoKey: latest]
    )
  }
}
