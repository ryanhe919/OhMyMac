// 安全与隐私主工作区视图，承载双行工具栏与恶意软件查杀、0700 隔离区、权限审计和隐私清理四合一切换。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 承载安全与隐私工作区双行工具栏、恶意软件查杀、安全隔离区、全局权限审计与隐私清理界面的根视图。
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
      modeStrip
        .padding(.bottom, 10)
      Group {
        switch store.workspaceMode {
        case .malware:
          MalwareScannerView(
            store: store.malwareStore,
            onOpenQuarantine: {
              store.workspaceMode = .quarantine
            }
          )
        case .quarantine:
          QuarantineView(store: store.malwareStore)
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
      case .malware, .quarantine:
        await store.malwareStore.loadIfNeeded()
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
    .sheet(isPresented: quarantineConfirmSheetBinding) {
      MalwareQuarantineConfirmSheet(store: store.malwareStore)
    }
    .sheet(item: pendingDestroyBinding) { entry in
      QuarantineDestroyConfirmSheet(
        entry: entry,
        isExecuting: store.malwareStore.isMutating,
        errorMessage: store.malwareStore.lastError,
        onConfirm: { phrase in
          store.malwareStore.confirmPermanentDestroy(typedPhrase: phrase)
        },
        onCancel: {
          store.malwareStore.cancelPermanentDestroy()
        }
      )
    }
    .sheet(isPresented: ruleUpdateSheetBinding) {
      MalwareRuleUpdateSheet(store: store.malwareStore)
    }
  }

  private var toolbar: some View {
    MacToolbar(L10n.tr("protection.title")) {
      FixedStatusPill(mode: activeStatusPillMode)
      Spacer(minLength: 8)
      trailingToolbarControls
    }
  }

  @ViewBuilder
  private var modeStrip: some View {
    let bar = MacFloatingGlassBar(
      selection: $store.workspaceMode,
      options: ProtectionWorkspaceMode.allCases,
      title: { $0.displayName },
      badge: { mode in
        switch mode {
        case .malware:
          return store.malwareStore.threatCount > 0
            ? "\(store.malwareStore.threatCount)" : nil
        case .quarantine:
          return !store.malwareStore.quarantineEntries.isEmpty
            ? "\(store.malwareStore.quarantineEntries.count)" : nil
        case .permissions:
          return store.highRiskAppCount > 0 ? "\(store.highRiskAppCount)" : nil
        case .privacy:
          return store.privacyStore.cleanableFindingCount > 0
            ? "\(store.privacyStore.cleanableFindingCount)" : nil
        }
      }
    )
    .disabled(store.hasActiveOperations)

    if layout.narrow {
      ScrollView(.horizontal, showsIndicators: false) {
        bar
      }
      .frame(maxWidth: .infinity, alignment: .leading)
    } else {
      HStack(spacing: 0) {
        bar
        Spacer(minLength: 0)
      }
    }
  }

  @ViewBuilder
  private var trailingToolbarControls: some View {
    switch store.workspaceMode {
    case .malware:
      HStack(spacing: 8) {
        GlassSearchField(
          text: malwareSearchBinding,
          prompt: L10n.tr("malware.search.prompt")
        )
        .frame(width: layout.narrow ? 148 : 196)

        GlassBubbleButton(
          nil,
          systemImage: "arrow.down.doc",
          tooltip: L10n.tr("malware.action.ruleUpdate"),
          isDisabled: store.hasActiveOperations
        ) {
          store.malwareStore.isRuleUpdateSheetPresented = true
        }
        .fixedSize()

        if store.malwareStore.isScanning {
          GlassBubbleButton(
            L10n.tr("malware.action.cancelScan"),
            systemImage: "xmark.circle",
            tint: Theme.dangerCoral
          ) {
            store.malwareStore.cancelScan()
          }
          .fixedSize()
        } else {
          GlassBubbleButton(
            store.malwareStore.report == nil
              ? L10n.tr("malware.action.startScan")
              : L10n.tr("malware.action.rescan"),
            systemImage: "shield.lefthalf.filled.badge.checkmark",
            tint: Theme.accentBlue,
            isProminent: true,
            isDisabled: store.hasActiveOperations
          ) {
            Task { await store.malwareStore.startScan() }
          }
          .fixedSize()
        }
      }

    case .quarantine:
      HStack(spacing: 8) {
        GlassSearchField(
          text: malwareSearchBinding,
          prompt: L10n.tr("malware.quarantine.searchPrompt")
        )
        .frame(width: layout.narrow ? 168 : 220)

        GlassBubbleButton(
          nil,
          systemImage: "arrow.clockwise",
          tooltip: L10n.tr("protection.action.refresh"),
          isDisabled: store.hasActiveOperations
        ) {
          store.malwareStore.refreshVaultAndStatus()
        }
        .fixedSize()
      }

    case .permissions, .privacy:
      HStack(spacing: 8) {
        GlassSearchField(
          text: activeSearchBinding,
          prompt: store.workspaceMode == .permissions
            ? L10n.tr("protection.search.prompt")
            : L10n.tr("privacy.search.prompt")
        )
        .frame(width: layout.narrow ? 172 : 220)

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
    switch store.workspaceMode {
    case .malware, .quarantine: return store.malwareStore.isScanning
    case .permissions: return store.isScanning
    case .privacy: return store.privacyStore.isScanning
    }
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

  private var malwareSearchBinding: Binding<String> {
    Binding(
      get: { store.malwareStore.searchText },
      set: { store.malwareStore.searchText = $0 }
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

  private var quarantineConfirmSheetBinding: Binding<Bool> {
    Binding(
      get: { store.malwareStore.isQuarantineConfirmPresented },
      set: { presented in
        if !presented {
          store.malwareStore.cancelQuarantineConfirmation()
        }
      }
    )
  }

  private var pendingDestroyBinding: Binding<QuarantineEntry?> {
    Binding(
      get: { store.malwareStore.pendingDestroyEntry },
      set: { next in
        if next == nil {
          store.malwareStore.cancelPermanentDestroy()
        }
      }
    )
  }

  private var ruleUpdateSheetBinding: Binding<Bool> {
    Binding(
      get: { store.malwareStore.isRuleUpdateSheetPresented },
      set: { store.malwareStore.isRuleUpdateSheetPresented = $0 }
    )
  }

  private var activeStatusPillMode: FixedStatusPill.Mode {
    switch store.workspaceMode {
    case .malware:
      return malwareStatusPillMode
    case .quarantine:
      return quarantineStatusPillMode
    case .permissions:
      return permissionsStatusPillMode
    case .privacy:
      return privacyStatusPillMode
    }
  }

  private var malwareStatusPillMode: FixedStatusPill.Mode {
    let malware = store.malwareStore
    if malware.isUpdatingRules {
      return .busy(message: L10n.tr("malware.status.updatingRules"), fraction: 0.6)
    }
    if malware.isMutating {
      return .busy(message: L10n.tr("malware.status.mutating"), fraction: 0.65)
    }
    if malware.isScanning {
      return .busy(message: L10n.tr("malware.status.scanning"), fraction: 0.45)
    }
    if let error = malware.lastError {
      return .error(message: error)
    }
    if let report = malware.report {
      if !report.threats.isEmpty {
        return .idle(
          text: L10n.tr(
            "malware.status.threatsFound",
            Int64(report.threats.count),
            String(report.ruleDb.version)
          ),
          tint: Theme.dangerCoral
        )
      }
      return .idle(
        text: L10n.tr("malware.status.cleanSummary", Int64(report.scannedFileCount)),
        tint: Theme.safeEmerald
      )
    }
    return .idle(
      text: L10n.tr("malware.status.idle", String(malware.statusOverview.ruleDb.version)),
      tint: Theme.accentBlue
    )
  }

  private var quarantineStatusPillMode: FixedStatusPill.Mode {
    let malware = store.malwareStore
    if malware.isMutating {
      return .busy(message: L10n.tr("malware.status.mutating"), fraction: 0.6)
    }
    if let error = malware.lastError {
      return .error(message: error)
    }
    return .idle(
      text: L10n.tr(
        "malware.quarantine.statusSummary",
        Int64(malware.quarantineEntries.count),
        ProtectionFormatting.formatBytes(malware.quarantineTotalBytes)
      ),
      tint: malware.quarantineEntries.isEmpty ? Theme.safeEmerald : Theme.brewAmber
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
