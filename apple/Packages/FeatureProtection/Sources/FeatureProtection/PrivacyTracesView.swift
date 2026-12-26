// 隐私痕迹清理主视图，展示四维液态玻璃指标卡、运行中浏览器告警、Safari FDA 引导与分组清理卡片。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 呈现浏览器隐私、系统最近记录与 Wi-Fi 历史清理工作台的主体视图。
struct PrivacyTracesView: View {
  @Bindable var store: PrivacyStore
  @Environment(\.macLayout) private var layout
  @Environment(\.fullDiskAccessActions) private var fdaActions
  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  var body: some View {
    OhMyMacScrollView {
      VStack(alignment: .leading, spacing: 14) {
        summaryMetricsGrid

        if !store.runningBrowsers.isEmpty {
          runningBrowsersBanner
        }

        if store.safariFdaRestricted {
          safariFdaBanner
        }

        if let notice = store.lastNotice {
          noticeBanner(notice)
        }

        if let error = store.lastError {
          errorBanner(error)
        }

        controlsBar
        if let aiCoordinator, !store.filteredFindings.isEmpty {
          ProtectionAIBatchBanner(
            coordinator: aiCoordinator,
            configActions: aiConfigActions,
            domain: .protectionPrivacy,
            itemIDs: store.filteredFindings.map(
              ProtectionAIReviewSupport.privacyFindingItemID(for:)
            ),
            applySafeTitle: AIReviewLabels.selectSafeItemsButton,
            onApplySafe: store.isMutationLocked
              ? nil
              : {
                ProtectionAIReviewSupport.applyAISafePrivacySelection(
                  to: store,
                  coordinator: aiCoordinator
                )
              }
          )
        }
        contentSection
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
        title: L10n.tr("privacy.metric.reclaimable"),
        value: ProtectionFormatting.formatBytes(store.totalSizeBytes),
        subtitle: L10n.tr(
          "privacy.metric.reclaimableSub", Int64(store.report?.findings.count ?? 0)),
        systemImage: "eye.slash.fill",
        tint: Theme.accentBlue,
        isSelected: store.filter == .all
      ) {
        store.filter = .all
      }

      SceneMetricCard(
        title: L10n.tr("privacy.metric.runningBrowsers"),
        value: "\(store.runningBrowsers.count)",
        subtitle: store.runningBrowsers.isEmpty
          ? L10n.tr("privacy.metric.noRunningBrowsers")
          : L10n.tr("privacy.metric.runningBrowsersSub", Int64(store.runningBrowsers.count)),
        systemImage: store.runningBrowsers.isEmpty
          ? "checkmark.shield.fill"
          : "exclamationmark.lock.fill",
        tint: store.runningBrowsers.isEmpty ? Theme.safeEmerald : Theme.brewAmber,
        isSelected: store.filter == .browsers
      ) {
        store.filter = store.filter == .browsers ? .all : .browsers
      }

      SceneMetricCard(
        title: L10n.tr("privacy.metric.cookieWhitelist"),
        value: "\(store.cookieWhitelist.count)",
        subtitle: L10n.tr("privacy.metric.cookieWhitelistSub", Int64(store.cookieWhitelist.count)),
        systemImage: "person.badge.key.fill",
        tint: Theme.storeIndigo
      ) {
        store.openWhitelistEditor()
      }

      SceneMetricCard(
        title: L10n.tr("privacy.metric.safariAccess"),
        value: store.safariFdaRestricted
          ? L10n.tr("privacy.metric.safariRestricted")
          : L10n.tr("privacy.metric.safariFull"),
        subtitle: store.safariFdaRestricted
          ? L10n.tr("privacy.metric.safariRestrictedSub")
          : L10n.tr("privacy.metric.safariFullSub"),
        systemImage: store.safariFdaRestricted
          ? "lock.trianglebadge.exclamationmark.fill" : "safari",
        tint: store.safariFdaRestricted ? Theme.brewAmber : Theme.safeEmerald,
        isDimmed: store.report == nil
      ) {
        if store.safariFdaRestricted {
          openFullDiskAccessFlow()
        }
      }
    }
  }

  private var runningBrowsersBanner: some View {
    let names = store.runningBrowsers.map(\.displayName).joined(separator: ", ")
    return GlassSurfaceCard(
      padding: 13, cornerRadius: 15, tint: Theme.brewAmber, isHighlighted: true
    ) {
      HStack(alignment: .center, spacing: 12) {
        Image(systemName: "exclamationmark.lock.fill")
          .font(.system(size: 17, weight: .semibold))
          .foregroundStyle(Theme.brewAmber)
          .frame(width: 34, height: 34)
          .background(
            Theme.brewAmber.opacity(0.15),
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
          )

        VStack(alignment: .leading, spacing: 3) {
          Text(L10n.tr("privacy.runningBanner.title"))
            .font(.system(size: 13, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Text(L10n.tr("privacy.runningBanner.body", names))
            .font(.system(size: 12))
            .foregroundStyle(Theme.detail)
            .fixedSize(horizontal: false, vertical: true)
        }
        Spacer(minLength: 4)
      }
    }
  }

  private var safariFdaBanner: some View {
    GlassSurfaceCard(padding: 13, cornerRadius: 15, tint: Theme.brewAmber) {
      HStack(alignment: .center, spacing: 12) {
        Image(systemName: "lock.shield.fill")
          .font(.system(size: 17, weight: .semibold))
          .foregroundStyle(Theme.brewAmber)
          .frame(width: 34, height: 34)
          .background(
            Theme.brewAmber.opacity(0.15),
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
          )

        VStack(alignment: .leading, spacing: 3) {
          Text(L10n.tr("privacy.fda.bannerTitle"))
            .font(.system(size: 13, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Text(L10n.tr("privacy.fda.bannerBody"))
            .font(.system(size: 12))
            .foregroundStyle(Theme.detail)
            .fixedSize(horizontal: false, vertical: true)
        }

        Spacer(minLength: 8)

        GlassBubbleButton(
          L10n.tr("protection.action.grantFDA"),
          systemImage: "hand.raised.fill",
          tint: Theme.brewAmber,
          isProminent: true
        ) {
          openFullDiskAccessFlow()
        }
        .fixedSize()
      }
    }
  }

  private var controlsBar: some View {
    HStack(spacing: 10) {
      GlassSegmentedBar(
        selection: $store.filter,
        options: PrivacyFilterMode.allCases,
        compact: layout.narrow,
        title: { $0.displayName },
        icon: { $0.systemImage }
      )

      Spacer(minLength: 6)

      if let aiCoordinator, !store.filteredFindings.isEmpty {
        AIReviewActionButton(
          L10n.tr("ai.w2c.action.reviewShort"),
          loadingTitle: AIReviewLabels.reviewingButton,
          tooltip: AIReviewLabels.privacyMetadataOnlyNotice,
          isLoading: aiCoordinator.isReviewing(domain: .protectionPrivacy),
          isCompact: layout.narrow,
          isDisabled: store.isMutationLocked
        ) {
          triggerPrivacyReview(coordinator: aiCoordinator)
        }
      }

      GlassBubbleButton(
        L10n.tr("privacy.action.manageWhitelist", Int64(store.cookieWhitelist.count)),
        systemImage: "person.badge.key",
        tint: Theme.storeIndigo,
        isDisabled: store.isMutationLocked
      ) {
        store.openWhitelistEditor()
      }
      .fixedSize()

      if layout.narrow {
        let allSelected = store.areAllFilteredCleanableSelected
        GlassBubbleButton(
          nil,
          systemImage: allSelected ? "checklist.unchecked" : "checklist.checked",
          tooltip: allSelected
            ? L10n.tr("privacy.action.deselectAll")
            : L10n.tr("privacy.action.selectAll"),
          isDisabled: store.isMutationLocked || store.filteredCleanableFindings.isEmpty
        ) {
          if allSelected {
            store.deselectAll()
          } else {
            store.selectAllCleanable()
          }
        }
        .fixedSize()
      } else {
        let allSelected = store.areAllFilteredCleanableSelected
        Button(
          allSelected
            ? L10n.tr("privacy.action.deselectAll")
            : L10n.tr("privacy.action.selectAll")
        ) {
          if allSelected {
            store.deselectAll()
          } else {
            store.selectAllCleanable()
          }
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .disabled(store.isMutationLocked || store.filteredCleanableFindings.isEmpty)
        .fixedSize()
      }

      GlassBubbleButton(
        L10n.tr("privacy.action.cleanSelected", Int64(store.selectedFindings.count)),
        systemImage: "trash.fill",
        tint: Theme.dangerCoral,
        isProminent: true,
        isDisabled: store.isMutationLocked || store.selectedFindings.isEmpty
      ) {
        store.requestCleanConfirmation()
      }
      .fixedSize()
    }
  }

  @ViewBuilder
  private var contentSection: some View {
    if store.isScanning && store.report == nil {
      loadingCard
    } else if store.filteredFindings.isEmpty {
      emptyStateView
    } else {
      LazyVStack(spacing: 12) {
        ForEach(store.browserGroups) { group in
          PrivacyBrowserGroupCard(
            group: group,
            isExpanded: store.isGroupExpanded("browser:\(group.id)"),
            selectedIDs: store.selectedFindingIDs,
            isLocked: store.isMutationLocked,
            onToggleExpand: { store.toggleGroupExpanded("browser:\(group.id)") },
            onToggleFinding: { store.toggleSelection(for: $0) }
          )
        }

        if !store.recentItemFindings.isEmpty {
          PrivacySectionGroupCard(
            title: L10n.tr("privacy.group.recentItems"),
            subtitle: L10n.tr("privacy.group.recentItemsSub"),
            systemImage: "doc.text.magnifyingglass",
            tint: Theme.caskViolet,
            findings: store.recentItemFindings,
            isExpanded: store.isGroupExpanded("section:recent"),
            selectedIDs: store.selectedFindingIDs,
            isLocked: store.isMutationLocked,
            onToggleExpand: { store.toggleGroupExpanded("section:recent") },
            onToggleFinding: { store.toggleSelection(for: $0) }
          )
        }

        if !store.wifiFindings.isEmpty {
          PrivacySectionGroupCard(
            title: L10n.tr("privacy.group.wifiHistory"),
            subtitle: L10n.tr("privacy.group.wifiHistorySub"),
            systemImage: "wifi",
            tint: Theme.safeEmerald,
            findings: store.wifiFindings,
            isExpanded: store.isGroupExpanded("section:wifi"),
            selectedIDs: store.selectedFindingIDs,
            isLocked: store.isMutationLocked,
            onToggleExpand: { store.toggleGroupExpanded("section:wifi") },
            onToggleFinding: { store.toggleSelection(for: $0) }
          )
        }
      }
    }
  }

  private var loadingCard: some View {
    GlassSurfaceCard(padding: 24, cornerRadius: 16) {
      HStack(spacing: 10) {
        ProgressView().controlSize(.small)
        Text(L10n.tr("privacy.status.scanning"))
          .font(.system(size: 13))
          .foregroundStyle(Theme.detail)
        Spacer()
      }
    }
  }

  private var emptyStateView: some View {
    GlassEmptyStateCard(
      title: store.hasActiveFilter
        ? L10n.tr("privacy.empty.filteredTitle")
        : L10n.tr("privacy.empty.title"),
      subtitle: store.hasActiveFilter
        ? L10n.tr("privacy.empty.filteredSubtitle")
        : L10n.tr("privacy.empty.subtitle"),
      systemImage: store.hasActiveFilter ? "line.3.horizontal.decrease.circle" : "checkmark.shield",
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

  /// 按操作结果严重度渲染成功、部分跳过警告或失败提示横幅。
  private func noticeBanner(_ message: String) -> some View {
    let style: (tint: Color, icon: String) =
      switch store.noticeSeverity {
      case .info: (Theme.safeEmerald, "checkmark.circle.fill")
      case .warning: (Theme.brewAmber, "exclamationmark.triangle.fill")
      case .error: (Theme.dangerCoral, "xmark.octagon.fill")
      }
    return GlassSurfaceCard(padding: 12, cornerRadius: 14, tint: style.tint) {
      HStack(spacing: 10) {
        Image(systemName: style.icon)
          .foregroundStyle(style.tint)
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

  /// 渲染隐私扫描或清理异常时的红色错误横幅。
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

  /// 优先拉起外壳托管的完全磁盘访问权限引导面板，不可用时直达系统设置。
  private func openFullDiskAccessFlow() {
    if let fdaActions {
      fdaActions.openGuide()
    } else {
      store.openFullDiskAccessSettings()
    }
  }

  /// 对当前筛选的隐私痕迹发现批量发起纯元数据 AI 审核。
  private func triggerPrivacyReview(coordinator: AIReviewCoordinator) {
    let inputs = store.filteredFindings
      .prefix(ProtectionAIReviewSupport.maxBatchItems)
      .map(ProtectionAIReviewSupport.makePrivacyFindingInput(_:))
    ProtectionAIReviewSupport.triggerReview(
      coordinator: coordinator,
      configActions: aiConfigActions,
      domain: .protectionPrivacy,
      items: inputs,
      contextHint: "Evaluate browser privacy trace clearing impact on active logins and sessions"
    )
  }
}
