// 提供主窗口分栏容器的工作区内容分发、路由切换、权限刷新与侧边栏徽章格式化扩展。

import FeatureCleanup
import FeatureCloudEmail
import FeatureClutter
import FeaturePerformance
import FeatureProtection
import FeatureSmartCare
import FeatureSoftware
import FeatureSpaceLens
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

extension RootSplitView {
  @ViewBuilder
  var detailContent: some View {
    switch selectedSection {
    case .smartCare:
      SmartCareDashboardView(
        store: smartCareStore,
        onNavigateSection: { target in
          navigate(toTargetSection: target)
        },
        onOpenAssistant: {
          setAssistantPresented(true)
        }
      )
    case .deepCleanup:
      DeepCleanupDashboardView(store: cleanupStore)
    case .protection:
      ProtectionDashboardView(store: protectionStore)
    case .clutter:
      ClutterDashboardView(store: clutterStore)
    case .spaceLens:
      SpaceLensDashboardView(store: spaceLensStore)
    case .cloudCleanup:
      CloudCleanupDashboardView(store: cloudStore)
    case .performance:
      PerformanceDashboardView(store: performanceStore)
    case .software:
      SoftwareDashboardView(store: softwareStore)
    case .myActivity:
      MyActivityView(store: smartCareStore)
    case .aiAssistant:
      AIModelsDashboardView(coordinator: aiReviewCoordinator)
    case .diagnostics:
      CoreDiagnosticsView(engine: engine, health: $health)
    }
  }

  var assistantDrawerOverlay: some View {
    ZStack(alignment: .trailing) {
      Theme.veil.opacity(colorScheme == .dark ? 0.53 : 0.28)
        .contentShape(Rectangle())
        .ignoresSafeArea()
        .onTapGesture {
          setAssistantPresented(false)
        }

      AssistantDrawerView(
        store: smartCareStore,
        onNavigateSection: { target in
          navigate(toTargetSection: target)
        },
        onClose: {
          setAssistantPresented(false)
        }
      )
      .padding(12)
      .transition(.move(edge: .trailing).combined(with: .opacity))
    }
  }

  /// 将字符串路由标识解析为目标侧边栏工作区并同步深度清理缓存或软件更新视图模式。
  func navigate(toTargetSection target: String) {
    let normalized = target.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    guard let section = AppSection.fromTargetSectionID(normalized) else { return }
    if section == .diagnostics {
      health = engine.health()
    } else if section == .myActivity {
      smartCareStore.refreshActivities()
    } else if section == .deepCleanup {
      if selectedSection == .deepCleanup {
        syncCleanupCachedReportIfAllowed()
      }
    } else if section == .software && (normalized == "software" || normalized == "updates") {
      softwareStore.mode = .updates
    } else if section == .software && normalized == "applications" {
      softwareStore.mode = .allApps
    } else if section == .performance
      && (normalized == "browser_care" || normalized == "browsercare")
    {
      performanceStore.mode = .browserCare
      Task {
        await performanceStore.refreshBrowserCare()
      }
    } else if section == .protection {
      if normalized == "privacy" {
        protectionStore.workspaceMode = .privacy
      } else if normalized == "permissions" {
        protectionStore.workspaceMode = .permissions
      } else if normalized == "quarantine" {
        protectionStore.workspaceMode = .quarantine
        Task { await protectionStore.malwareStore.refreshFromEngine() }
      } else if normalized == "protection" || normalized == "protect" || normalized == "malware" {
        protectionStore.workspaceMode = .malware
        Task { await protectionStore.malwareStore.refreshFromEngine() }
      }
    }
    if reduceMotion {
      selectedSection = section
    } else {
      withAnimation(.snappy(duration: 0.24, extraBounce: 0.04)) {
        selectedSection = section
      }
    }
  }

  /// 按无障碍动效偏好切换智能助手侧边抽屉的显隐状态并与浮动详情面板互斥。
  func setAssistantPresented(_ presented: Bool) {
    if presented {
      softwareStore.selectedItemID = nil
    }
    if reduceMotion {
      smartCareStore.isAssistantPresented = presented
    } else {
      withAnimation(.snappy(duration: 0.24, extraBounce: 0.04)) {
        smartCareStore.isAssistantPresented = presented
      }
    }
  }

  /// 在不存在挂起后台扫描横幅时以保留用户自定义勾选的方式同步深度清理缓存报告。
  func syncCleanupCachedReportIfAllowed() {
    guard !cleanupStore.hasPendingBackgroundScan else { return }
    cleanupStore.reloadCachedReportRespectingSelection(
      fallbackReport: smartCareStore.report?.cleanupReport
    )
  }

  /// 消费主窗口关闭期间暂存的路由跳转、屏幕清洁、AI 快捷配置及应用更新挂起动作。
  func consumePendingMainWindowActions() {
    if let pendingTarget = menuBarPreferences?.consumePendingNavigationTarget() {
      navigate(toTargetSection: pendingTarget.rawValue)
    }
    if menuBarPreferences?.consumePendingScreenCleaningSheet() == true {
      _ = screenCleaningCoordinator.refreshEnvironment()
      isShowingScreenCleaningSheet = true
    }
    if pendingActions.consumePendingAIQuickSetup() {
      isShowingAIQuickSetupSheet = true
    }
    let pendingCheckUpdates = pendingActions.consumePendingCheckForUpdates()
    let pendingUpdateAction = updateManager.consumePendingSheetAction()
    if pendingCheckUpdates {
      isShowingUpdateSheet = true
      Task {
        await updateManager.checkForUpdates(userInitiated: true)
      }
    } else if let pendingUpdateAction {
      handlePendingUpdateAction(pendingUpdateAction)
    }
  }

  /// 执行挂起的更新面板展示或自动替换重启操作。
  private func handlePendingUpdateAction(_ action: PendingUpdateSheetAction) {
    if action == .installAndRestart
      && !hasActiveOperations && updateManager.canAutoInstallReadyUpdate
    {
      Task {
        let started = await updateManager.installPreparedUpdateAndRestart()
        if !started {
          isShowingUpdateSheet = true
        }
      }
    } else {
      isShowingUpdateSheet = true
    }
  }

  /// 启动完全磁盘访问权限悬浮引导向导。
  func startFDACoach() {
    FullDiskAccessCoachController.shared.start(
      canRelaunch: { !hasActiveOperations }
    )
  }

  /// 处理权限状态变更并在首次授权后刷新全部受完全磁盘访问权限影响的已加载工作区状态。
  func handleFDAStatusUpdate(_ latest: FullDiskAccessStatus) {
    let becameGranted = !fdaStatus.isGranted && latest.isGranted
    fdaStatus = latest
    guard becameGranted else { return }

    refreshSoftwareAfterFDAGrant()
    refreshCleanupAndStorageAfterFDAGrant()
    refreshProtectionAndPerformanceAfterFDAGrant()
  }

  /// 在获得完全磁盘访问权限后刷新应用管理已加载的存储分解、治理状态、全局空间与扩展清单。
  private func refreshSoftwareAfterFDAGrant() {
    if let target = softwareStore.inspectingFilesItem ?? softwareStore.selectedItem {
      Task {
        await softwareStore.loadBreakdown(for: target, force: true)
        await softwareStore.loadGovernance(for: target, force: true)
      }
    }
    if softwareStore.spaceReport != nil && !softwareStore.isScanningSpace {
      Task {
        await softwareStore.loadGlobalSpace(force: true)
      }
    }
    if softwareStore.extensionInventory != nil && !softwareStore.isScanningExtensions {
      Task {
        await softwareStore.loadExtensions(force: true)
      }
    }
  }

  /// 在获得完全磁盘访问权限后按需重扫智能养护、深度清理、杂乱整理、空间透镜与云盘已加载视图。
  private func refreshCleanupAndStorageAfterFDAGrant() {
    if smartCareStore.report != nil,
      !smartCareStore.isScanning,
      !smartCareStore.isExecutingSafeCleanup
    {
      Task {
        await smartCareStore.runScan()
      }
    }
    if cleanupStore.report != nil,
      !cleanupStore.isScanning,
      !cleanupStore.isExecutingCleanup
    {
      Task {
        await cleanupStore.scan()
      }
    }
    if clutterStore.report != nil,
      !clutterStore.isScanning,
      !clutterStore.isTrashing,
      !clutterStore.similarState.isTrashing
    {
      Task {
        await clutterStore.scanNow()
      }
    }
    if clutterStore.similarState.report != nil,
      !clutterStore.similarState.isScanning,
      !clutterStore.isTrashing,
      !clutterStore.similarState.isTrashing
    {
      Task {
        await clutterStore.scanSimilarImagesNow()
      }
    }
    if spaceLensStore.summary != nil,
      !spaceLensStore.isScanning,
      !spaceLensStore.isMovingToTrash
    {
      spaceLensStore.startScan(rootPath: spaceLensStore.selectedRootPath)
    }
    if cloudStore.report != nil,
      !cloudStore.isScanning,
      !cloudStore.isMutationLocked
    {
      Task {
        await cloudStore.refresh()
      }
    }
  }

  /// 在获得完全磁盘访问权限后刷新安全权限、隐私痕迹、恶意软件查杀以及启动项与浏览器管家状态。
  private func refreshProtectionAndPerformanceAfterFDAGrant() {
    if protectionStore.report != nil,
      !protectionStore.isScanning,
      !protectionStore.isRevoking
    {
      Task {
        await protectionStore.refresh()
      }
    }
    if protectionStore.privacyStore.report != nil,
      !protectionStore.privacyStore.isScanning,
      !protectionStore.privacyStore.isMutationLocked
    {
      Task {
        await protectionStore.privacyStore.refresh()
      }
    }
    if protectionStore.malwareStore.report != nil,
      !protectionStore.malwareStore.hasActiveOperations
    {
      Task {
        await protectionStore.malwareStore.startScan()
      }
    }
    if performanceStore.hasLoadedStartupItems, !performanceStore.isLoadingStartupItems {
      Task {
        await performanceStore.refreshStartupItems()
      }
    }
    if performanceStore.hasLoadedBrowserCare,
      !performanceStore.isLoadingBrowserCare,
      !performanceStore.isRunningBrowserCareAction
    {
      Task {
        await performanceStore.refreshBrowserCare()
      }
    }
  }

  /// 将可回收字节数格式化为紧凑的侧边栏徽章文本。
  static func compactBytesBadge(_ bytes: UInt64) -> String {
    let b = Double(bytes)
    if b >= 1_000_000_000 {
      return String(format: "%.1fG", b / 1_000_000_000)
    } else if b >= 1_000_000 {
      return String(format: "%.0fM", b / 1_000_000)
    } else if b >= 1_000 {
      return String(format: "%.0fK", b / 1_000)
    }
    return "\(bytes)B"
  }
}
