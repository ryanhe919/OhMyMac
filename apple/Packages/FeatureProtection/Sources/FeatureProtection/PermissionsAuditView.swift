// 全局应用权限审计主视图，展示四维概览指标、完全磁盘访问引导横幅、双向视图切换与分组审计列表。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 呈现全机 TCC 双向审查指标卡、筛选栏、权限受限引导及可折叠分组卡片的主体视图。
struct PermissionsAuditView: View {
  @Bindable var store: ProtectionStore
  @Environment(\.macLayout) private var layout
  @Environment(\.fullDiskAccessActions) private var fdaActions
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  var body: some View {
    OhMyMacScrollView {
      VStack(alignment: .leading, spacing: 14) {
        summaryMetricsGrid

        if store.isPartiallyRestricted {
          fdaRestrictedBanner
        }

        if let notice = store.lastNotice {
          noticeBanner(notice)
        }

        if let error = store.lastError {
          errorBanner(error)
        }

        controlsBar
        if let aiCoordinator, store.report != nil {
          ProtectionAIBatchBanner(
            coordinator: aiCoordinator,
            configActions: aiConfigActions,
            domain: .protectionPermissions,
            itemIDs: store.filteredApplications.map(
              ProtectionAIReviewSupport.permissionAppItemID(for:)
            )
          )
        }
        auditContentSection
      }
      .padding(.vertical, 6)
      .padding(.bottom, 16)
    }
  }

  private var summaryMetricsGrid: some View {
    let columns = Array(
      repeating: GridItem(.flexible(), spacing: 10),
      count: layout.narrow ? 2 : 4
    )
    return LazyVGrid(columns: columns, spacing: 10) {
      SceneMetricCard(
        title: L10n.tr("protection.metric.totalAllowed"),
        value: "\(store.totalAllowedCount)",
        subtitle: L10n.tr("protection.metric.totalAllowedSub", store.totalAllowedCount),
        systemImage: "checkmark.shield.fill",
        tint: Theme.accentBlue,
        isSelected: store.filter == .all
      ) {
        store.filter = .all
      }

      SceneMetricCard(
        title: L10n.tr("protection.metric.highRiskApps"),
        value: "\(store.highRiskAppCount)",
        subtitle: store.highRiskAppCount > 0
          ? L10n.tr("protection.metric.highRiskAppsSub", store.highRiskAppCount)
          : L10n.tr("protection.metric.allSafe"),
        systemImage: "exclamationmark.shield.fill",
        tint: store.highRiskAppCount > 0 ? Theme.dangerCoral : Theme.safeEmerald,
        isSelected: store.filter == .highRisk
      ) {
        store.filter = store.filter == .highRisk ? .all : .highRisk
      }

      SceneMetricCard(
        title: L10n.tr("protection.metric.orphans"),
        value: "\(store.orphanGrantCount)",
        subtitle: store.orphanGrantCount > 0
          ? L10n.tr("protection.metric.orphansSub")
          : L10n.tr("protection.metric.noOrphans"),
        systemImage: "app.dashed",
        tint: store.orphanGrantCount > 0 ? Theme.brewAmber : Theme.safeEmerald,
        isSelected: store.filter == .orphans
      ) {
        store.filter = store.filter == .orphans ? .all : .orphans
      }

      SceneMetricCard(
        title: L10n.tr("protection.metric.visibility"),
        value: visibilityCardState.value,
        subtitle: visibilityCardState.subtitle,
        systemImage: visibilityCardState.symbol,
        tint: visibilityCardState.tint,
        isDimmed: store.report == nil
      ) {
        if store.isPartiallyRestricted {
          openFullDiskAccessFlow()
        }
      }
    }
  }

  private var visibilityCardState: (value: String, subtitle: String, symbol: String, tint: Color) {
    guard store.report != nil else {
      return (
        L10n.tr("protection.metric.visibilityPending"),
        L10n.tr("protection.metric.visibilityPendingSub"),
        "clock",
        Theme.detail
      )
    }
    if store.isPartiallyRestricted {
      return (
        L10n.tr("protection.metric.visibilityLimited"),
        L10n.tr("protection.metric.visibilitySystemLocked"),
        "lock.trianglebadge.exclamationmark.fill",
        Theme.brewAmber
      )
    }
    return (
      L10n.tr("protection.metric.visibilityFull"),
      L10n.tr("protection.metric.visibilityFullSub"),
      "externaldrive.badge.checkmark",
      Theme.safeEmerald
    )
  }

  private var fdaRestrictedBanner: some View {
    GlassSurfaceCard(padding: 14, cornerRadius: 15, tint: Theme.brewAmber, isHighlighted: true) {
      HStack(alignment: .center, spacing: 12) {
        Image(systemName: "lock.shield.fill")
          .font(.system(size: 18, weight: .semibold))
          .foregroundStyle(Theme.brewAmber)
          .frame(width: 34, height: 34)
          .background(
            Theme.brewAmber.opacity(0.15),
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
          )

        VStack(alignment: .leading, spacing: 3) {
          Text(L10n.tr("protection.fda.bannerTitle"))
            .font(.system(size: 13, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Text(
            store.isUserDBRestricted
              ? L10n.tr("protection.fda.bannerBoth")
              : L10n.tr("protection.fda.bannerSystemOnly")
          )
          .font(.system(size: 12))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
        }

        Spacer(minLength: 8)

        HStack(spacing: 8) {
          GlassBubbleButton(
            L10n.tr("protection.action.grantFDA"),
            systemImage: "hand.raised.fill",
            tint: Theme.brewAmber,
            isProminent: true
          ) {
            openFullDiskAccessFlow()
          }
          .fixedSize()

          if !layout.narrow {
            Button(L10n.tr("protection.action.openFDASettings")) {
              store.openFullDiskAccessSettings()
            }
            .buttonStyle(MacButtonStyle(.link))
            .fixedSize()
          }
        }
      }
    }
  }

  private var controlsBar: some View {
    HStack(spacing: 10) {
      GlassSegmentedBar(
        selection: $store.groupingMode,
        options: PermissionsGroupingMode.allCases,
        compact: layout.narrow,
        title: { $0.displayName },
        icon: { $0.systemImage }
      )

      Spacer(minLength: 6)

      GlassSegmentedBar(
        selection: $store.filter,
        options: PermissionsAuditFilter.allCases,
        compact: layout.narrow,
        title: { $0.displayName }
      )

      if store.hasActiveFilter {
        Button(L10n.tr("common.resetFilters")) {
          store.clearFilters()
        }
        .buttonStyle(MacButtonStyle(.link))
        .fixedSize()
      }

      if let aiCoordinator, !store.filteredApplications.isEmpty {
        AIReviewActionButton(
          L10n.tr("ai.w2c.action.reviewShort"),
          loadingTitle: AIReviewLabels.reviewingButton,
          tooltip: AIReviewLabels.privacyMetadataOnlyNotice,
          isLoading: aiCoordinator.isReviewing(domain: .protectionPermissions),
          isCompact: layout.narrow,
          isDisabled: store.hasActiveOperations
        ) {
          triggerPermissionsReview(coordinator: aiCoordinator)
        }
      }
    }
  }

  @ViewBuilder
  private var auditContentSection: some View {
    if store.isScanning && store.report == nil {
      loadingCard
    } else {
      switch store.groupingMode {
      case .byPermission:
        let groups = store.filteredServiceGroups
        if groups.isEmpty {
          emptyStateView
        } else {
          LazyVStack(spacing: 12) {
            ForEach(groups) { group in
              PermissionServiceGroupCard(
                group: group,
                isExpanded: store.isGroupExpanded("svc:\(group.id)"),
                isActionDisabled: store.hasActiveOperations,
                revokingEntryIDs: store.revokingEntryIDs,
                onToggleExpand: { store.toggleGroupExpanded("svc:\(group.id)") },
                onRevokeEntry: { entry in
                  Task { await store.revokePermission(entry: entry) }
                },
                onOpenSettings: { url in
                  store.openSystemSettings(url: url)
                }
              )
            }
          }
        }

      case .byApplication:
        let apps = store.filteredApplications
        if apps.isEmpty {
          emptyStateView
        } else {
          LazyVStack(spacing: 12) {
            ForEach(apps) { app in
              PermissionAppGroupCard(
                app: app,
                isExpanded: store.isGroupExpanded("app:\(app.id)"),
                isActionDisabled: store.hasActiveOperations,
                revokingEntryIDs: store.revokingEntryIDs,
                onToggleExpand: { store.toggleGroupExpanded("app:\(app.id)") },
                onRevokeEntry: { entry in
                  Task { await store.revokePermission(entry: entry) }
                },
                onRequestBatchRevoke: { targetApp in
                  store.requestBatchRevoke(for: targetApp)
                },
                onOpenSettings: { url in
                  store.openSystemSettings(url: url)
                },
                onRevealFinder: { path in
                  store.revealAppInFinder(path: path)
                }
              )
            }
          }
        }
      }
    }
  }

  private var loadingCard: some View {
    GlassSurfaceCard(padding: 24, cornerRadius: 16) {
      HStack(spacing: 10) {
        ProgressView().controlSize(.small)
        Text(L10n.tr("protection.status.scanning"))
          .font(.system(size: 13))
          .foregroundStyle(Theme.detail)
        Spacer()
      }
    }
  }

  private var emptyStateView: some View {
    GlassEmptyStateCard(
      title: store.hasActiveFilter
        ? L10n.tr("protection.empty.filteredTitle")
        : L10n.tr("protection.empty.title"),
      subtitle: store.hasActiveFilter
        ? L10n.tr("protection.empty.filteredSubtitle")
        : L10n.tr("protection.empty.subtitle"),
      systemImage: store.hasActiveFilter ? "line.3.horizontal.decrease.circle" : "shield.slash",
      tint: Theme.accentBlue,
      actionTitle: store.hasActiveFilter
        ? L10n.tr("common.resetFilters")
        : L10n.tr("protection.action.refresh"),
      actionIcon: store.hasActiveFilter ? "xmark.circle" : "arrow.clockwise"
    ) {
      if store.hasActiveFilter {
        store.clearFilters()
      } else {
        Task { await store.refresh() }
      }
    }
  }

  /// 渲染单条或批量权限撤销成功后的绿色反馈横幅。
  private func noticeBanner(_ message: String) -> some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 14, tint: Theme.safeEmerald) {
      HStack(spacing: 10) {
        Image(systemName: "checkmark.circle.fill")
          .foregroundStyle(Theme.safeEmerald)
        Text(message)
          .font(.system(size: 12.5, weight: .medium))
          .foregroundStyle(Theme.ink)
        Spacer()
        Button(L10n.tr("common.close")) {
          store.dismissNotice()
        }
        .buttonStyle(MacButtonStyle(.link))
      }
    }
  }

  /// 渲染权限撤销受限或失败时的红色错误提示横幅。
  private func errorBanner(_ message: String) -> some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 14, tint: Theme.dangerCoral) {
      HStack(spacing: 10) {
        Image(systemName: "exclamationmark.triangle.fill")
          .foregroundStyle(Theme.dangerCoral)
        Text(message)
          .font(.system(size: 12.5))
          .foregroundStyle(Theme.ink)
          .lineLimit(2)
        Spacer()
        Button(L10n.tr("common.close")) {
          store.dismissError()
        }
        .buttonStyle(MacButtonStyle(.link))
      }
    }
  }

  /// 优先打开外壳托管的完全磁盘访问权限引导面板，不可用时直达系统设置。
  private func openFullDiskAccessFlow() {
    if let fdaActions {
      fdaActions.openGuide()
    } else {
      store.openFullDiskAccessSettings()
    }
  }

  /// 对高危组合、未签名、残留孤立或当前筛选出的应用 TCC 权限发起批量 AI 审核。
  private func triggerPermissionsReview(coordinator: AIReviewCoordinator) {
    let targetApps = ProtectionAIReviewSupport.prioritizedPermissionApps(
      from: store.filteredApplications
    )
    let inputs = targetApps.map(ProtectionAIReviewSupport.makePermissionAppInput(_:))
    ProtectionAIReviewSupport.triggerReview(
      coordinator: coordinator,
      configActions: aiConfigActions,
      domain: .protectionPermissions,
      items: inputs,
      contextHint: "Audit macOS TCC privacy grants for high-risk combos, unsigned apps, and orphans"
    )
  }
}
