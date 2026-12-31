// 安全与隐私主工作区视图，承载双行工具栏、统一模态弹窗路由与恶意软件查杀/隔离区/权限审计/隐私清理切换。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 承载安全与隐私工作区双行工具栏、恶意软件查杀、安全隔离区、全局权限审计与隐私清理界面的根视图。
public struct ProtectionDashboardView: View {
  /// 统一汇总安全与隐私工作区全部模态确认与配置弹窗，避免同一视图链式挂载多枚 `.sheet`。
  private enum ProtectionSheet: Identifiable {
    case batchRevoke(PermissionBatchRevokeRequest)
    case cookieWhitelist
    case privacyCleanConfirm
    case malwareQuarantineConfirm([MalwareThreat])
    case quarantineDestroyConfirm(QuarantineEntry)
    case malwareRuleUpdate
    case realtimeAlertDetail(RealtimeMalwareAlert)

    var id: String {
      switch self {
      case .batchRevoke(let req): return "revoke:\(req.id)"
      case .cookieWhitelist: return "privacy:cookie-whitelist"
      case .privacyCleanConfirm: return "privacy:clean-confirm"
      case .malwareQuarantineConfirm(let items):
        return "malware:quarantine:\(items.map(\.id).joined(separator: ","))"
      case .quarantineDestroyConfirm(let entry): return "quarantine:destroy:\(entry.id)"
      case .malwareRuleUpdate: return "malware:rule-update"
      case .realtimeAlertDetail(let alert): return "malware:realtime-alert:\(alert.id)"
      }
    }
  }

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
        await store.refreshTccIfStale()
      case .privacy:
        await store.privacyStore.loadIfNeeded()
      }
    }
    .sheet(item: activeSheetBinding) { sheet in
      sheetContent(for: sheet)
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
        .frame(width: layout.narrow ? 172 : 210)

        GlassBubbleButton(
          nil,
          systemImage: "arrow.down.doc",
          tooltip: L10n.tr("malware.action.ruleUpdate"),
          isDisabled: store.hasActiveOperations
        ) {
          store.malwareStore.openRuleUpdateSheet()
        }
        .fixedSize()

        if store.malwareStore.isScanning {
          let cancelLabel = L10n.tr("malware.action.cancelScan")
          GlassBubbleButton(
            layout.narrow ? nil : cancelLabel,
            systemImage: "xmark.circle",
            tooltip: cancelLabel,
            tint: Theme.dangerCoral,
            isDisabled: store.malwareStore.isCancellingScan
          ) {
            store.malwareStore.cancelScan()
          }
          .fixedSize()
        } else {
          let scanLabel =
            store.malwareStore.report == nil
            ? L10n.tr("malware.action.startScan")
            : L10n.tr("malware.action.rescan")
          GlassBubbleButton(
            layout.narrow ? nil : scanLabel,
            systemImage: "shield.lefthalf.filled.badge.checkmark",
            tooltip: scanLabel,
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
          text: quarantineSearchBinding,
          prompt: L10n.tr("malware.quarantine.searchPrompt")
        )
        .frame(width: layout.narrow ? 168 : 220)

        GlassBubbleButton(
          nil,
          systemImage: "arrow.clockwise",
          tooltip: L10n.tr("protection.action.refresh"),
          isDisabled: store.hasActiveOperations
        ) {
          Task { await store.malwareStore.refreshVaultAndStatus(refreshRuleStatus: true) }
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

  /// 按当前激活弹窗路由枚举渲染对应模态弹窗内容，并在闭包内显式捕获确认目标快照。
  @ViewBuilder
  private func sheetContent(for sheet: ProtectionSheet) -> some View {
    switch sheet {
    case .batchRevoke(let request):
      PermissionRevokeConfirmSheet(
        request: request,
        isExecuting: store.isRevoking,
        onOpenSystemSettings: { url in
          store.openSystemSettings(url: url)
        },
        onConfirm: {
          Task { await store.confirmBatchRevoke(request: request) }
        },
        onCancel: {
          store.cancelBatchRevoke()
        }
      )

    case .cookieWhitelist:
      CookieWhitelistSheet(store: store.privacyStore)

    case .privacyCleanConfirm:
      PrivacyCleanConfirmSheet(store: store.privacyStore)

    case .malwareQuarantineConfirm(let targets):
      MalwareQuarantineConfirmSheet(
        targets: targets,
        isExecuting: store.malwareStore.isMutating,
        onConfirm: {
          Task { await store.malwareStore.confirmQuarantineSelected(targets: targets) }
        },
        onCancel: {
          store.malwareStore.cancelQuarantineConfirmation()
        }
      )

    case .quarantineDestroyConfirm(let entry):
      QuarantineDestroyConfirmSheet(
        entry: entry,
        isExecuting: store.malwareStore.isMutating,
        errorMessage: store.malwareStore.sheetError,
        onConfirm: { phrase in
          await store.malwareStore.confirmPermanentDestroy(entry: entry, typedPhrase: phrase)
        },
        onCancel: {
          store.malwareStore.cancelPermanentDestroy()
        }
      )

    case .malwareRuleUpdate:
      MalwareRuleUpdateSheet(store: store.malwareStore)

    case .realtimeAlertDetail(let alert):
      RealtimeAlertDetailSheet(
        alert: alert,
        isExecuting: store.malwareStore.isMutating,
        errorMessage: store.malwareStore.sheetError,
        onQuarantine: {
          Task { await store.malwareStore.quarantineRealtimeAlert(alert) }
        },
        onWhitelistAndDismiss: {
          Task { await store.malwareStore.whitelistAndDismissRealtimeAlert(alert) }
        },
        onRevealFinder: {
          store.malwareStore.revealInFinder(path: alert.threat.filePath)
        },
        onClose: {
          store.malwareStore.closeRealtimeAlertDetail()
        }
      )
    }
  }

  private var activeSheetBinding: Binding<ProtectionSheet?> {
    Binding(
      get: {
        if let revoke = store.pendingBatchRevoke {
          return .batchRevoke(revoke)
        }
        if store.privacyStore.isWhitelistSheetPresented {
          return .cookieWhitelist
        }
        if store.privacyStore.isConfirmCleanSheetPresented {
          return .privacyCleanConfirm
        }
        if let targets = store.malwareStore.pendingQuarantineTargets {
          return .malwareQuarantineConfirm(targets)
        }
        if let entry = store.malwareStore.pendingDestroyEntry {
          return .quarantineDestroyConfirm(entry)
        }
        if store.malwareStore.isRuleUpdateSheetPresented {
          return .malwareRuleUpdate
        }
        if let alert = store.malwareStore.inspectingRealtimeAlert {
          return .realtimeAlertDetail(alert)
        }
        return nil
      },
      set: { next in
        guard next == nil else { return }
        if store.pendingBatchRevoke != nil {
          store.cancelBatchRevoke()
        }
        if store.privacyStore.isWhitelistSheetPresented {
          store.privacyStore.isWhitelistSheetPresented = false
        }
        if store.privacyStore.isConfirmCleanSheetPresented {
          store.privacyStore.cancelCleanConfirmation()
        }
        if store.malwareStore.pendingQuarantineTargets != nil {
          store.malwareStore.cancelQuarantineConfirmation()
        }
        if store.malwareStore.pendingDestroyEntry != nil {
          store.malwareStore.cancelPermanentDestroy()
        }
        if store.malwareStore.isRuleUpdateSheetPresented {
          store.malwareStore.closeRuleUpdateSheet()
        }
        if store.malwareStore.inspectingRealtimeAlert != nil {
          store.malwareStore.closeRealtimeAlertDetail()
        }
      }
    )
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
      get: { store.malwareStore.malwareSearchText },
      set: { store.malwareStore.malwareSearchText = $0 }
    )
  }

  private var quarantineSearchBinding: Binding<String> {
    Binding(
      get: { store.malwareStore.quarantineSearchText },
      set: { store.malwareStore.quarantineSearchText = $0 }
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
    if malware.isRunningIncrementalScan {
      return .busy(
        message: L10n.tr("malware.realtime.action.scanningIncremental"),
        fraction: 0.5
      )
    }
    if let error = malware.lastError {
      return .error(message: error)
    }
    if malware.threatCount > 0 {
      let version = malware.effectiveRuleDb.version
      return .idle(
        text: L10n.tr(
          "malware.status.threatsFound",
          Int64(malware.threatCount),
          String(version)
        ),
        tint: Theme.dangerCoral
      )
    }
    if let report = malware.report {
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
