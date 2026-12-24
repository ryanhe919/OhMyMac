// 统一软件更新中心主视图，负责渠道筛选、列表框架与批量更新栏。

import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 汇总多渠道软件更新与批量升级队列的主视图。
struct SoftwareUpdaterView: View {
  @Bindable var store: SoftwareStore
  @Environment(\.colorScheme) var scheme

  var currentItems: [SoftwareItem] {
    store.updaterItems(for: store.updateChannelFilter)
  }

  var focusedItem: SoftwareItem? {
    if let id = store.focusedUpdateAppID, let found = store.items.first(where: { $0.id == id }) {
      return found
    }
    return currentItems.first ?? store.outdatedItems.first
  }

  var selectedUpgradable: [SoftwareItem] {
    store.visibleUniverse.filter {
      store.selectedUpdateAppIDs.contains($0.id)
        && store.updateStatus(for: $0).isUpdateAvailable
        && store.updateStatus(for: $0).supportsInAppUpgrade
    }
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      channelFilterBar

      HStack(alignment: .top, spacing: 18) {
        leftUpdateList
          .frame(maxWidth: .infinity, maxHeight: .infinity)

        rightDetailAndStreamPanel
          .frame(width: 336)
      }

      bottomBatchUpgradeBar
    }
  }

  private var channelFilterBar: some View {
    HStack(spacing: 10) {
      ScrollView(.horizontal, showsIndicators: false) {
        MacFloatingGlassBar(
          selection: $store.updateChannelFilter,
          options: UpdateChannelFilter.allCases,
          title: { $0.displayName },
          badge: { "\(store.updaterItems(for: $0).count)" }
        )
      }
      .fixedSize(horizontal: false, vertical: true)

      if store.transitiveDependencyCount > 0 {
        Toggle(isOn: $store.showFormulaDependencies) {
          Text(L10n.tr("updates.includeDeps"))
            .font(.system(size: 11.5))
            .foregroundStyle(Theme.detail)
        }
        .toggleStyle(.checkbox)
        .fixedSize()
      }
    }
  }

  private var leftUpdateList: some View {
    let upToDateCount = store.updaterItems(for: .upToDate).count
    let adoptableCount = store.adoptableUpToDateItems.count
    let unsupportedCount = store.updaterItems(for: .unsupported).count

    return MacGroup(cornerRadius: 18, horizontalPadding: 14) {
      HStack {
        Text(
          store.updateChannelFilter == .allOutdated
            ? L10n.tr("updates.header.outdated", currentItems.count)
            : L10n.tr(
              "updates.header.filtered", store.updateChannelFilter.displayName, currentItems.count)
        )
        .font(.system(size: 13.5, weight: .semibold))
        Spacer()
        if store.updateChannelFilter == .allOutdated
          || store.updateChannelFilter == .brewCask
          || store.updateChannelFilter == .brewFormula
          || store.updateChannelFilter == .appStore
          || store.updateChannelFilter == .independent
        {
          Button(L10n.tr("updates.selectAllUpgradable")) {
            let upgradable = currentItems.filter {
              store.updateStatus(for: $0).supportsInAppUpgrade
            }
            store.selectedUpdateAppIDs = Set(upgradable.map(\.id))
          }
          .buttonStyle(MacButtonStyle(.link))
          .font(.system(size: 12))
          .disabled(store.isUpgrading)
        }
      }
      .padding(.vertical, 11)

      MacRule()

      if store.isCheckingUpdates && currentItems.isEmpty {
        VStack(spacing: 10) {
          ProgressView()
          Text(L10n.tr("updates.checking"))
            .font(.system(size: 12.5))
            .foregroundStyle(Theme.detail)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(32)
      } else if currentItems.isEmpty {
        VStack(spacing: 8) {
          Image(
            systemName: store.updateChannelFilter == .pinnedOrIgnored
              ? "pin.slash" : "checkmark.seal.fill"
          )
          .font(.system(size: 28))
          .foregroundStyle(
            store.updateChannelFilter == .pinnedOrIgnored ? Theme.detail : Theme.safeEmerald)
          Text(emptyTitleForCurrentFilter)
            .font(.system(size: 14.5, weight: .semibold))
          if let checked = store.lastUpdateCheckDate {
            Text(
              L10n.tr(
                "updates.lastChecked", checked.formatted(date: .omitted, time: .shortened))
            )
            .font(.system(size: 12))
            .foregroundStyle(Theme.detail)
          }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(32)
      } else {
        OhMyMacScrollView(trailingInset: 0) {
          LazyVStack(spacing: 0) {
            ForEach(currentItems) { item in
              updaterRow(item)
              MacRule()
            }
          }
        }
      }

      VStack(alignment: .leading, spacing: 3) {
        HStack(spacing: 6) {
          Image(systemName: "checkmark").font(.system(size: 10, weight: .bold)).foregroundStyle(
            Theme.safeEmerald)
          Text(
            L10n.tr("updates.summary.upToDate", upToDateCount)
              + (adoptableCount > 0
                ? L10n.tr("updates.summary.adoptableSuffix", adoptableCount) : "")
          )
        }
        if unsupportedCount > 0 {
          HStack(spacing: 6) {
            Image(systemName: "info.circle").font(.system(size: 10.5))
            Text(L10n.tr("updates.summary.unsupported", unsupportedCount))
          }
        }
      }
      .font(.system(size: 11.5))
      .foregroundStyle(Theme.detail)
      .frame(maxWidth: .infinity, alignment: .leading)
      .padding(.vertical, 10)
    }
  }

  private var emptyTitleForCurrentFilter: String {
    switch store.updateChannelFilter {
    case .allOutdated: L10n.tr("updates.empty.allUpToDate")
    case .pinnedOrIgnored: L10n.tr("updates.empty.noPinned")
    default: L10n.tr("updates.empty.category")
    }
  }

  private var bottomBatchUpgradeBar: some View {
    let count = selectedUpgradable.count
    let brewManaged = selectedUpgradable.filter {
      if case .brewUpgrade = store.updateStatus(for: $0).executionPlan { return true }
      return false
    }.count
    let adoptCount = selectedUpgradable.filter {
      store.updateStatus(for: $0).executionPlan.isRouteABrewAdopt
    }.count
    let sparkleCount = selectedUpgradable.filter {
      store.updateStatus(for: $0).executionPlan.isRouteBSparkleDirect
    }.count
    let masCount = selectedUpgradable.filter {
      store.updateStatus(for: $0).executionPlan.isMasUpgrade
    }.count

    var breakdownParts: [String] = []
    if brewManaged > 0 { breakdownParts.append("\(brewManaged) Brew") }
    if masCount > 0 { breakdownParts.append("\(masCount) App Store") }
    if adoptCount > 0 {
      breakdownParts.append("\(adoptCount) \(L10n.tr("updates.badge.brewAdopt"))")
    }
    if sparkleCount > 0 { breakdownParts.append("\(sparkleCount) Sparkle") }
    let breakdownSuffix =
      breakdownParts.isEmpty ? "" : " (\(breakdownParts.joined(separator: " · ")))"

    return HStack(spacing: 12) {
      VStack(alignment: .leading, spacing: 3) {
        Text(L10n.tr("updates.bar.selected", count, breakdownSuffix))
          .font(.system(size: 12.5, weight: .semibold).monospacedDigit())
        HStack(spacing: 12) {
          if store.isHomebrewInstalled {
            Toggle(L10n.tr("updates.bar.autoClean"), isOn: $store.autoCleanBrewCacheAfterUpgrade)
              .toggleStyle(.checkbox)
              .font(.system(size: 11.5))
              .foregroundStyle(Theme.detail)
              .help(L10n.tr("updates.bar.autoCleanTooltip"))
          } else {
            Text(L10n.tr("updates.bar.noBrewHint"))
              .font(.system(size: 11.5))
              .foregroundStyle(Theme.detail)
          }
        }
      }

      Spacer()

      if !store.isMasInstalled && store.isHomebrewInstalled {
        Button(L10n.tr("updates.bar.installMas")) {
          store.requestInstallMasCLI()
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .disabled(store.isUpgrading)
        .help(L10n.tr("updates.bar.installMasTooltip"))
      } else {
        Button(L10n.tr("updates.bar.openAppStore")) {
          if let url = URL(string: "macappstore://showUpdatesPage") {
            MacOSHostServices.openExternalURL(url)
          }
        }
        .buttonStyle(MacButtonStyle(.secondary))
      }

      Button {
        store.requestUpgradeConfirmation(for: selectedUpgradable)
      } label: {
        if store.isUpgrading {
          let activeStep = min(store.upgradeCompletedCount + 1, max(store.upgradeTotalCount, 1))
          Text(L10n.tr("updates.bar.upgrading", activeStep, max(store.upgradeTotalCount, 1)))
        } else {
          Text(L10n.tr("updates.bar.upgradeSelected", count))
        }
      }
      .buttonStyle(MacButtonStyle(.primary))
      .disabled(count == 0 || store.isUpgrading)
    }
    .padding(.horizontal, 16)
    .padding(.vertical, 10)
    .macGlassPanel(cornerRadius: 16)
  }
}
