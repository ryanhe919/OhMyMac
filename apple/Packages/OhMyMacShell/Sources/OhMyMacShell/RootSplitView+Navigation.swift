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
      cleanupStore.reloadCachedReport(fallbackReport: smartCareStore.report?.cleanupReport)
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

  /// 启动完全磁盘访问权限悬浮引导向导。
  func startFDACoach() {
    FullDiskAccessCoachController.shared.start(
      canRelaunch: { !hasActiveOperations },
      onStatusChanged: { latest in
        handleFDAStatusUpdate(latest)
      }
    )
  }

  /// 处理权限状态变更并在首次授权后刷新受影响的存储与治理视图数据。
  func handleFDAStatusUpdate(_ latest: FullDiskAccessStatus) {
    let becameGranted = !fdaStatus.isGranted && latest.isGranted
    fdaStatus = latest
    guard becameGranted else { return }

    if let target = softwareStore.inspectingFilesItem ?? softwareStore.selectedItem {
      Task {
        await softwareStore.loadBreakdown(for: target, force: true)
        await softwareStore.loadGovernance(for: target, force: true)
      }
    }
    if softwareStore.spaceReport != nil {
      Task {
        await softwareStore.loadGlobalSpace(force: true)
      }
    }
    if protectionStore.report != nil {
      Task {
        await protectionStore.refresh()
      }
    }
    if protectionStore.privacyStore.report != nil {
      Task {
        await protectionStore.privacyStore.refresh()
      }
    }
    if cloudStore.report != nil {
      Task {
        await cloudStore.refresh()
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
