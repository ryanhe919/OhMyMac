// 安全与隐私主工作区视图，承载顶部工具栏、分段导航与全局应用权限审计中心内容区。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 承载安全与隐私工作区工具栏、权限审计主界面与批量撤销确认弹窗的根视图。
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
        }
      }
      .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
    }
    .task {
      await store.loadIfNeeded()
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
  }

  private var toolbar: some View {
    MacToolbar(L10n.tr("protection.title")) {
      FixedStatusPill(mode: statusPillMode)

      MacFloatingGlassBar(
        selection: $store.workspaceMode,
        options: ProtectionWorkspaceMode.allCases,
        title: { $0.displayName },
        badge: { mode in
          if mode == .permissions && store.highRiskAppCount > 0 {
            return "\(store.highRiskAppCount)"
          }
          return nil
        }
      )

      Spacer(minLength: 6)

      HStack(spacing: 8) {
        GlassSearchField(
          text: $store.searchText,
          prompt: L10n.tr("protection.search.prompt")
        )
        .frame(width: layout.narrow ? 186 : 224)

        GlassBubbleButton(
          nil,
          systemImage: "arrow.clockwise",
          tooltip: L10n.tr("protection.action.refresh"),
          isSpinning: store.isScanning,
          isDisabled: store.isScanning || store.isRevoking
        ) {
          Task { await store.refresh() }
        }
        .fixedSize()
      }
    }
  }

  private var statusPillMode: FixedStatusPill.Mode {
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
}
