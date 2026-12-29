// 浏览器管家（Browser Care）主视图，展示 Chromium 实时标签负载、隐私保障横幅、快捷整理栏与域名治理列表。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 承载 Chrome、Arc、Edge、Brave 实时标签治理与 Native Messaging 宿主配置入口的主工作区视图。
struct BrowserCareView: View {
  @Bindable var store: PerformanceStore
  @Environment(\.macLayout) private var layout

  var body: some View {
    OhMyMacScrollView {
      VStack(alignment: .leading, spacing: 16) {
        metricsHeaderGrid
        privacyGuaranteeBanner
        controlsBar

        if let notice = store.browserCareNotice {
          noticeBanner(notice)
        }

        if let error = store.browserCareError {
          errorBanner(error)
        }

        if store.isLoadingBrowserCare && !store.hasLoadedBrowserCare {
          loadingCard
        } else if store.browserCareOverview.connectedBrowserCount == 0
          && store.browserCareOverview.browsers.isEmpty
        {
          onboardingEmptyCard
        } else if store.browserCareFilter != nil && store.filteredBrowserCareSnapshots.isEmpty {
          filteredEmptyCard
        } else {
          connectedBrowsersSection
          domainsBreakdownSection
        }
      }
      .padding(.vertical, 6)
      .padding(.bottom, 16)
    }
    .task {
      await store.loadBrowserCareIfNeeded()
    }
    .alert(
      L10n.tr("perf.browserCare.domain.confirmTitle"),
      isPresented: Binding(
        get: { store.pendingCloseDomainRequest != nil },
        set: { presented in
          if !presented { store.cancelCloseDomainTabs() }
        }
      ),
      presenting: store.pendingCloseDomainRequest
    ) { request in
      Button(L10n.tr("perf.browserCare.domain.confirmAction"), role: .destructive) {
        Task { await store.confirmCloseDomainTabs(request) }
      }
      Button(L10n.tr("common.cancel"), role: .cancel) {
        store.cancelCloseDomainTabs()
      }
    } message: { request in
      Text(
        L10n.tr(
          "perf.browserCare.domain.confirmMessage",
          Int64(request.closableCount),
          request.domain
        )
      )
    }
  }

  private var metricsHeaderGrid: some View {
    let columns = Array(
      repeating: GridItem(.flexible(), spacing: 10),
      count: layout.narrow ? 2 : 4
    )
    return LazyVGrid(columns: columns, spacing: 10) {
      SceneMetricCard(
        title: L10n.tr("perf.browserCare.metric.connected"),
        value: "\(store.displayedBrowserCareConnectedCount)",
        subtitle: L10n.tr(
          "perf.browserCare.metric.hostsInstalled",
          Int64(store.installedBrowserCareHostCount)
        ),
        systemImage: "cable.connector",
        tint: store.displayedBrowserCareConnectedCount > 0 ? Theme.safeEmerald : Theme.detail
      )

      SceneMetricCard(
        title: L10n.tr("perf.browserCare.metric.activeTabs"),
        value: "\(store.displayedBrowserCareTotalTabs)",
        subtitle: L10n.tr(
          "perf.browserCare.metric.discardedSuffix",
          Int64(store.displayedBrowserCareDiscardedTabs)
        ),
        systemImage: "macwindow.on.rectangle",
        tint: Theme.accentBlue
      )

      SceneMetricCard(
        title: L10n.tr("perf.browserCare.metric.duplicates"),
        value: "\(store.displayedBrowserCareDuplicateTabs)",
        subtitle: L10n.tr("perf.browserCare.metric.duplicatesHint"),
        systemImage: "square.on.square.dashed",
        tint: store.displayedBrowserCareDuplicateTabs > 0 ? Theme.brewAmber : Theme.safeEmerald
      )

      SceneMetricCard(
        title: L10n.tr("perf.browserCare.metric.inactive"),
        value: "\(store.displayedBrowserCareInactiveTabs)",
        subtitle: L10n.tr(
          "perf.browserCare.metric.idleThreshold",
          Int64(store.browserCareSnapshotIdleMinutes)
        ),
        systemImage: "moon.zzz.fill",
        tint: store.displayedBrowserCareInactiveTabs > 0 ? Theme.caskViolet : Theme.safeEmerald
      )
    }
  }

  private var privacyGuaranteeBanner: some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 14, tint: Theme.safeEmerald) {
      HStack(spacing: 10) {
        Image(systemName: "lock.shield.fill")
          .font(.system(size: 16, weight: .semibold))
          .foregroundStyle(Theme.safeEmerald)
        VStack(alignment: .leading, spacing: 2) {
          Text(L10n.tr("perf.browserCare.privacy.title"))
            .font(.system(size: 12.5, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Text(L10n.tr("perf.browserCare.privacy.detail"))
            .font(.system(size: 11.5))
            .foregroundStyle(Theme.detail)
            .fixedSize(horizontal: false, vertical: true)
        }
        Spacer(minLength: 6)
        StatusBadge(
          L10n.tr("perf.browserCare.privacy.badge"),
          systemImage: "checkmark.seal.fill",
          tint: Theme.safeEmerald
        )
      }
    }
  }

  private var controlsBar: some View {
    VStack(alignment: .leading, spacing: 10) {
      HStack(spacing: 8) {
        browserFilterPills
        Spacer(minLength: 6)
        GlassBubbleButton(
          layout.narrow ? nil : L10n.tr("perf.browserCare.action.hostSetup"),
          systemImage: "puzzlepiece.extension",
          tooltip: L10n.tr("perf.browserCare.action.hostSetup"),
          tint: Theme.safeEmerald
        ) {
          store.isShowingBrowserCareHostSheet = true
        }
        .fixedSize()
      }

      HStack(spacing: 8) {
        GlassBubbleButton(
          L10n.tr("perf.browserCare.action.closeDuplicates"),
          systemImage: "square.on.square.badge.person.crop",
          tint: Theme.accentBlue,
          isProminent: true,
          isDisabled: store.isRunningBrowserCareAction
            || store.displayedBrowserCareDuplicateTabs == 0
        ) {
          Task { await store.closeDuplicateBrowserTabs() }
        }
        .fixedSize()

        GlassBubbleButton(
          sleepInactiveButtonTitle,
          systemImage: "moon.zzz",
          tint: Theme.caskViolet,
          isDisabled: store.isRunningBrowserCareAction
            || store.displayedBrowserCareConnectedCount == 0
            || store.displayedBrowserCareTotalTabs == 0
        ) {
          Task { await store.discardInactiveBrowserTabs() }
        }
        .fixedSize()

        Spacer(minLength: 6)
        idlePresetPicker
      }
    }
  }

  private var browserFilterPills: some View {
    HStack(spacing: 6) {
      filterPillButton(title: L10n.tr("perf.browserCare.filter.all"), browser: nil)
      ForEach(ChromiumBrowserKind.allCases) { browser in
        filterPillButton(title: browser.shortName, browser: browser)
      }
    }
  }

  private var sleepInactiveButtonTitle: String {
    let base = L10n.tr("perf.browserCare.action.sleepInactive")
    guard store.browserCareIdleMinutes != store.browserCareSnapshotIdleMinutes else {
      return base
    }
    let presetText =
      BrowserCareIdlePreset(rawValue: store.browserCareIdleMinutes)?.displayName
      ?? "\(store.browserCareIdleMinutes)m"
    return "\(base) (\(presetText))"
  }

  private var idlePresetPicker: some View {
    let selection = Binding<BrowserCareIdlePreset>(
      get: {
        BrowserCareIdlePreset(rawValue: store.browserCareIdleMinutes) ?? .thirtyMinutes
      },
      set: { preset in
        store.setBrowserCareIdleMinutes(preset.rawValue)
      }
    )
    return HStack(spacing: 6) {
      if !layout.narrow {
        Text(L10n.tr("perf.browserCare.idle.label"))
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.detail)
      }
      GlassSegmentedBar(
        selection: selection,
        options: BrowserCareIdlePreset.allCases,
        compact: true,
        title: { $0.displayName }
      )
    }
  }

  private var onboardingEmptyCard: some View {
    GlassEmptyStateCard(
      title: L10n.tr("perf.browserCare.empty.title"),
      subtitle: L10n.tr("perf.browserCare.empty.subtitle"),
      systemImage: "puzzlepiece.extension.fill",
      tint: Theme.accentBlue,
      actionTitle: L10n.tr("perf.browserCare.action.hostSetup"),
      actionIcon: "wrench.and.screwdriver"
    ) {
      store.isShowingBrowserCareHostSheet = true
    }
  }

  private var filteredEmptyCard: some View {
    GlassSurfaceCard(padding: 18, cornerRadius: 15) {
      HStack(spacing: 10) {
        Image(systemName: store.browserCareFilter?.systemImage ?? "globe")
          .font(.system(size: 16, weight: .semibold))
          .foregroundStyle(Theme.detail)
        Text(
          L10n.tr(
            "perf.browserCare.filter.empty",
            store.browserCareFilter?.displayName ?? ""
          )
        )
        .font(.system(size: 12.5))
        .foregroundStyle(Theme.detail)
        Spacer()
      }
    }
  }

  private var connectedBrowsersSection: some View {
    VStack(alignment: .leading, spacing: 10) {
      Text(L10n.tr("perf.browserCare.section.browsers"))
        .font(.system(size: 13, weight: .semibold))
        .foregroundStyle(Theme.ink)

      let columns = Array(
        repeating: GridItem(.flexible(), spacing: 10),
        count: layout.narrow ? 1 : 2
      )
      LazyVGrid(columns: columns, spacing: 10) {
        ForEach(store.filteredBrowserCareSnapshots) { snap in
          BrowserCareSnapshotCard(snapshot: snap)
        }
      }
    }
  }

  private var domainsBreakdownSection: some View {
    VStack(alignment: .leading, spacing: 10) {
      HStack {
        Text(L10n.tr("perf.browserCare.section.domains"))
          .font(.system(size: 13, weight: .semibold))
          .foregroundStyle(Theme.ink)
        Spacer()
        Text(
          L10n.tr(
            "perf.browserCare.section.domainCount",
            Int64(store.aggregatedBrowserCareDomains.count)
          )
        )
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.detail)
      }

      if store.aggregatedBrowserCareDomains.isEmpty {
        GlassSurfaceCard(padding: 16, cornerRadius: 14) {
          Text(L10n.tr("perf.browserCare.domains.empty"))
            .font(.system(size: 12.5))
            .foregroundStyle(Theme.detail)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
      } else {
        GlassSurfaceCard(padding: 0, cornerRadius: 16) {
          LazyVStack(spacing: 0) {
            ForEach(Array(store.aggregatedBrowserCareDomains.enumerated()), id: \.element.id) {
              index, item in
              if index > 0 {
                MacRule()
              }
              BrowserCareDomainRow(
                item: item,
                isBusy: store.isRunningBrowserCareAction,
                onCloseDomain: {
                  store.requestCloseDomainTabs(
                    domain: item.domain,
                    closableCount: item.closableCount
                  )
                }
              )
            }
          }
        }
      }
    }
  }

  private var loadingCard: some View {
    GlassSurfaceCard(padding: 20, cornerRadius: 16) {
      HStack(spacing: 10) {
        ProgressView().controlSize(.small)
        Text(L10n.tr("perf.browserCare.status.loading"))
          .font(.system(size: 13))
          .foregroundStyle(Theme.detail)
        Spacer()
      }
    }
  }

  /// 渲染单个浏览器筛选胶囊按钮并突出当前选中态。
  private func filterPillButton(title: String, browser: ChromiumBrowserKind?) -> some View {
    let selected = store.browserCareFilter == browser
    return GlassBubbleButton(
      title,
      systemImage: browser?.systemImage ?? "square.grid.2x2",
      tint: selected ? Theme.accentBlue : nil,
      isProminent: selected
    ) {
      store.browserCareFilter = browser
    }
    .fixedSize()
  }

  /// 渲染操作成功反馈提示横幅。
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
          store.dismissBrowserCareNotice()
        }
        .buttonStyle(MacButtonStyle(.link))
      }
    }
  }

  /// 渲染离线或校验失败的错误提示横幅。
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
          store.dismissBrowserCareError()
        }
        .buttonStyle(MacButtonStyle(.link))
      }
    }
  }
}

/// 展示单个 Chromium 浏览器的连接状态、打开标签、重复标签、闲置标签与受保护标签分布卡片。
private struct BrowserCareSnapshotCard: View {
  let snapshot: BrowserCareBrowserSnapshot

  var body: some View {
    GlassSurfaceCard(padding: 14, cornerRadius: 15) {
      VStack(alignment: .leading, spacing: 10) {
        HStack(spacing: 8) {
          Image(systemName: snapshot.browser.systemImage)
            .font(.system(size: 15, weight: .semibold))
            .foregroundStyle(snapshot.connected ? Theme.accentBlue : Theme.detail)
          Text(snapshot.displayName)
            .font(.system(size: 13.5, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Spacer()
          StatusBadge(
            snapshot.connected
              ? L10n.tr("perf.browserCare.badge.connected")
              : L10n.tr("perf.browserCare.badge.offline"),
            systemImage: snapshot.connected ? "dot.radiowaves.left.and.right" : "bolt.slash",
            tint: snapshot.connected ? Theme.safeEmerald : Theme.detail
          )
        }

        HStack(spacing: 12) {
          statColumn(
            label: L10n.tr("perf.browserCare.stat.tabs"),
            value: "\(snapshot.totalTabs)",
            tint: Theme.ink
          )
          statColumn(
            label: L10n.tr("perf.browserCare.stat.duplicates"),
            value: "\(snapshot.duplicateTabs)",
            tint: snapshot.duplicateTabs > 0 ? Theme.brewAmber : Theme.detail
          )
          statColumn(
            label: L10n.tr("perf.browserCare.stat.inactive"),
            value: "\(snapshot.inactiveTabs)",
            tint: snapshot.inactiveTabs > 0 ? Theme.caskViolet : Theme.detail
          )
          statColumn(
            label: L10n.tr("perf.browserCare.stat.discarded"),
            value: "\(snapshot.discardedTabs)",
            tint: Theme.safeEmerald
          )
          statColumn(
            label: L10n.tr("perf.browserCare.stat.protected"),
            value: "\(snapshot.pinnedTabs &+ snapshot.audibleTabs)",
            tint: Theme.detail
          )
        }
      }
    }
  }

  /// 渲染单浏览器卡片内等宽数字对齐的紧凑计数列。
  private func statColumn(label: String, value: String, tint: Color) -> some View {
    VStack(alignment: .leading, spacing: 2) {
      Text(label)
        .font(.system(size: 10))
        .foregroundStyle(Theme.detail)
        .lineLimit(1)
      Text(value)
        .font(.system(size: 14, weight: .semibold, design: .rounded))
        .monospacedDigit()
        .foregroundStyle(tint)
    }
    .frame(maxWidth: .infinity, alignment: .leading)
  }
}

/// 展示按域名聚合的单行标签统计与触发二次确认批量关闭的操作按钮。
private struct BrowserCareDomainRow: View {
  let item: BrowserCareDomainSummary
  let isBusy: Bool
  let onCloseDomain: () -> Void

  var body: some View {
    HStack(spacing: 12) {
      Image(systemName: "globe")
        .font(.system(size: 13, weight: .semibold))
        .foregroundStyle(Theme.accentBlue)
        .frame(width: 26, height: 26)
        .background(
          Theme.accentBlue.opacity(0.12),
          in: RoundedRectangle(cornerRadius: 7, style: .continuous)
        )

      VStack(alignment: .leading, spacing: 3) {
        TruncatedTooltipText(
          item.domain,
          font: .system(size: 13, weight: .semibold),
          color: Theme.ink
        )
        HStack(spacing: 8) {
          Text(L10n.tr("perf.browserCare.domain.tabsCount", Int64(item.tabCount)))
            .font(.system(size: 11))
            .foregroundStyle(Theme.detail)
          if item.duplicateCount > 0 {
            StatusBadge(
              L10n.tr("perf.browserCare.domain.dupBadge", Int64(item.duplicateCount)),
              tint: Theme.brewAmber
            )
          }
          if item.inactiveCount > 0 {
            StatusBadge(
              L10n.tr("perf.browserCare.domain.idleBadge", Int64(item.inactiveCount)),
              tint: Theme.caskViolet
            )
          }
        }
      }

      Spacer(minLength: 8)

      GlassBubbleButton(
        L10n.tr("perf.browserCare.domain.closeButton", Int64(item.closableCount)),
        systemImage: "xmark.circle",
        tint: Theme.dangerCoral,
        isDisabled: isBusy || item.closableCount == 0
      ) {
        onCloseDomain()
      }
      .fixedSize()
    }
    .padding(.horizontal, 14)
    .padding(.vertical, 10)
  }
}
