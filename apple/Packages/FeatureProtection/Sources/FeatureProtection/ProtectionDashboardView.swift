// 安全与隐私主工作区视图，承载顶部工具栏、权限审计与隐私痕迹清理双模分段切换及确认弹窗。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 承载安全与隐私工作区工具栏、全局应用权限审计中心与隐私痕迹清理界面的根视图。
public struct ProtectionDashboardView: View {
  @Bindable private var store: ProtectionStore
  @Environment(\.macLayout) private var layout

  /// 初始化安全与隐私主工作区视图。
  public init(store: ProtectionStore) {
    self.store = store
  }

  public var body: some View {
    VStack(spacing: 0) {
      toolbar
      Group {
        switch store.workspaceMode {
        case .permissions:
          PermissionsAuditView(store: store)
        case .privacy:
          PrivacyTracesView(store: store.privacyStore)
        }
      }
      .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
    }
    .task(id: store.workspaceMode) {
      switch store.workspaceMode {
      case .permissions:
        await store.loadIfNeeded()
      case .privacy:
        await store.privacyStore.loadIfNeeded()
      }
    }
    .sheet(item: $store.pendingBatchRevoke) { request in
      PermissionRevokeConfirmSheet(
        request: request,
        isExecuting: store.isRevoking,
        onOpenSystemSettings: { url in
          store.openSystemSettings(url: url)
        },
        onConfirm: {
          Task { await store.confirmBatchRevoke() }
        },
        onCancel: {
          store.cancelBatchRevoke()
        }
      )
    }
    .sheet(isPresented: whitelistSheetBinding) {
      CookieWhitelistSheet(store: store.privacyStore)
    }
    .sheet(isPresented: cleanConfirmSheetBinding) {
      PrivacyCleanConfirmSheet(store: store.privacyStore)
    }
  }

  private var toolbar: some View {
    MacToolbar(L10n.tr("protection.title")) {
      FixedStatusPill(
        mode: store.workspaceMode == .permissions
          ? permissionsStatusPillMode : privacyStatusPillMode
      )

      MacFloatingGlassBar(
        selection: $store.workspaceMode,
        options: ProtectionWorkspaceMode.allCases,
        title: { $0.displayName },
        badge: { mode in
          switch mode {
          case .permissions:
            return store.highRiskAppCount > 0 ? "\(store.highRiskAppCount)" : nil
          case .privacy:
            return store.privacyStore.cleanableFindingCount > 0
              ? "\(store.privacyStore.cleanableFindingCount)" : nil
          }
        }
      )
      .disabled(store.hasActiveOperations)

      Spacer(minLength: 6)

      HStack(spacing: 8) {
        GlassSearchField(
          text: activeSearchBinding,
          prompt: store.workspaceMode == .permissions
            ? L10n.tr("protection.search.prompt")
            : L10n.tr("privacy.search.prompt")
        )
        .frame(width: layout.narrow ? 186 : 224)

        GlassBubbleButton(
          nil,
          systemImage: "arrow.clockwise",
          tooltip: L10n.tr("protection.action.refresh"),
          isSpinning: isCurrentModeScanning,
          isDisabled: store.hasActiveOperations
        ) {
          Task {
            if store.workspaceMode == .permissions {
              await store.refresh()
            } else {
              await store.privacyStore.refresh()
            }
          }
        }
        .fixedSize()
      }
    }
  }

  private var isCurrentModeScanning: Bool {
    store.workspaceMode == .permissions ? store.isScanning : store.privacyStore.isScanning
  }

  private var activeSearchBinding: Binding<String> {
    if store.workspaceMode == .permissions {
      return $store.searchText
    }
    return Binding(
      get: { store.privacyStore.searchText },
      set: { store.privacyStore.searchText = $0 }
    )
  }

  private var whitelistSheetBinding: Binding<Bool> {
    Binding(
      get: { store.privacyStore.isWhitelistSheetPresented },
      set: { store.privacyStore.isWhitelistSheetPresented = $0 }
    )
  }

  private var cleanConfirmSheetBinding: Binding<Bool> {
    Binding(
      get: { store.privacyStore.isConfirmCleanSheetPresented },
      set: { presented in
        if !presented {
          store.privacyStore.cancelCleanConfirmation()
        }
      }
    )
  }

  private var permissionsStatusPillMode: FixedStatusPill.Mode {
    if store.isRevoking {
      return .busy(message: L10n.tr("protection.status.revoking"), fraction: 0.6)
    }
    if store.isScanning {
      return .busy(message: L10n.tr("protection.status.scanning"), fraction: 0.45)
    }
    if let error = store.lastError {
      return .error(message: error)
    }
    if store.report != nil {
      return .idle(
        text: L10n.tr(
          "protection.status.summary",
          store.totalAllowedCount,
          store.highRiskAppCount
        ),
        tint: store.highRiskAppCount > 0 ? Theme.dangerCoral : Theme.safeEmerald
      )
    }
    return .idle(
      text: L10n.tr("protection.status.idle"),
      tint: Theme.accentBlue
    )
  }

  private var privacyStatusPillMode: FixedStatusPill.Mode {
    let privacy = store.privacyStore
    if privacy.isCleaning {
      return .busy(message: L10n.tr("privacy.status.cleaning"), fraction: 0.65)
    }
    if privacy.isScanning {
      return .busy(message: L10n.tr("privacy.status.scanning"), fraction: 0.45)
    }
    if let error = privacy.lastError {
      return .error(message: error)
    }
    if let report = privacy.report {
      return .idle(
        text: L10n.tr(
          "privacy.status.summary",
          Int64(report.findings.count),
          ProtectionFormatting.formatBytes(report.totalSizeBytes)
        ),
        tint: report.runningBrowsers.isEmpty ? Theme.safeEmerald : Theme.brewAmber
      )
    }
    return .idle(
      text: L10n.tr("privacy.status.idle"),
      tint: Theme.accentBlue
    )
  }
}
