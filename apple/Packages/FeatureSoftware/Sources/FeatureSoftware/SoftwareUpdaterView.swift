import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// Stitch Screen 14 + Top 1 & Top 3: Unified Updater Hub with Pin/Ignore rules, non-destructive `--adopt`,
/// `mas` CLI App Store updates, optional post-upgrade Brew cache auto-clean, and mandatory secondary confirmations.
struct SoftwareUpdaterView: View {
  @Bindable var store: SoftwareStore
  @Environment(\.colorScheme) private var scheme

  private var currentItems: [SoftwareItem] {
    store.updaterItems(for: store.updateChannelFilter)
  }

  private var focusedItem: SoftwareItem? {
    if let id = store.focusedUpdateAppID, let found = store.items.first(where: { $0.id == id }) {
      return found
    }
    return currentItems.first ?? store.outdatedItems.first
  }

  private var selectedUpgradable: [SoftwareItem] {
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

  // MARK: - Channel Filter Bar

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

  // MARK: - Left Updatable Apps List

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

  private func updaterRow(_ item: SoftwareItem) -> some View {
    let status = store.updateStatus(for: item)
    let isFocused = focusedItem?.id == item.id
    let isChecked = store.selectedUpdateAppIDs.contains(item.id)
    let itemState = store.upgradeItemStates[item.id]
    let isActivelyRunning: Bool = {
      if case .running = itemState { return true }
      return false
    }()

    return HStack(spacing: 10) {
      if status.isUpdateAvailable && status.supportsInAppUpgrade {
        Button {
          if isChecked {
            store.selectedUpdateAppIDs.remove(item.id)
          } else {
            store.selectedUpdateAppIDs.insert(item.id)
          }
        } label: {
          Image(systemName: isChecked ? "checkmark.square.fill" : "square")
            .font(.system(size: 15))
            .foregroundStyle(isChecked ? Theme.primaryButton : Theme.detail)
        }
        .buttonStyle(.plain)
        .disabled(store.isUpgrading)
        .accessibilityLabel(L10n.tr("updates.selectAppLabel", item.name))
        .accessibilityValue(isChecked ? L10n.tr("common.selected") : L10n.tr("common.unselected"))
      }

      SoftwareIcon(item: item, size: 36)

      VStack(alignment: .leading, spacing: 3) {
        HStack(spacing: 6) {
          Text(item.name)
            .font(.system(size: 13.5, weight: .semibold))
            .lineLimit(1)
          Text(routeBadgeTitle(for: status))
            .font(.system(size: 10.5, weight: .medium))
            .foregroundStyle(routeBadgeColor(for: status))
            .padding(.horizontal, 6.5)
            .padding(.vertical, 1.5)
            .background(routeBadgeBackground(for: status), in: Capsule())
            .help(routeBadgeHelp(for: status))
          if (item.requiresAdminUpgrade || status.requiresAdminExecution)
            && status.isUpdateAvailable
          {
            HStack(spacing: 3) {
              Image(systemName: "lock.fill")
                .font(.system(size: 8.5))
              Text(L10n.tr("updates.requiresAdmin"))
            }
            .font(.system(size: 10, weight: .semibold))
            .foregroundStyle(Theme.brewAmber)
            .padding(.horizontal, 6)
            .padding(.vertical, 1.5)
            .background(Theme.brewAmber.opacity(0.13), in: Capsule())
            .help(L10n.tr("updates.requiresAdminTooltip"))
          }
        }

        statusDetailLine(for: item, status: status)

        if isActivelyRunning, let liveText = store.activeUpgradeStatusText, !liveText.isEmpty {
          Text(liveText)
            .font(.system(size: 11).monospacedDigit())
            .foregroundStyle(Theme.accentBlue)
            .lineLimit(1)
            .truncationMode(.tail)
        } else if case .failed(let message) = itemState {
          Text(message)
            .font(.system(size: 11))
            .foregroundStyle(Theme.dangerCoral)
            .lineLimit(1)
            .truncationMode(.tail)
            .help(message)
        }
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      rowTrailingActions(item: item, status: status, itemState: itemState)
    }
    .padding(.horizontal, 10)
    .padding(.vertical, 10)
    .background(
      isFocused ? Theme.selection : Color.clear,
      in: RoundedRectangle(cornerRadius: 11, style: .continuous)
    )
    .contentShape(Rectangle())
    .onTapGesture { store.focusedUpdateAppID = item.id }
  }

  @ViewBuilder
  private func statusDetailLine(for item: SoftwareItem, status: SoftwareUpdateStatus) -> some View {
    switch status {
    case .updateAvailable(let latest, _, _, let date, _, let execution):
      HStack(spacing: 4) {
        Text(item.version ?? L10n.tr("common.unknown"))
          .foregroundStyle(Theme.detail)
        Image(systemName: "arrow.right")
          .font(.system(size: 9.5, weight: .bold))
          .foregroundStyle(Theme.accentBlue)
        Text(latest)
          .fontWeight(.semibold)
          .foregroundStyle(Theme.accentBlue)
        if let date {
          Text("· \(date)").foregroundStyle(Theme.detail)
        } else {
          switch execution {
          case .brewUpgrade:
            Text("· \(L10n.tr("updates.inline.oneClick"))").foregroundStyle(Theme.detail)
          case .brewCaskAdopt(let token, _, _):
            Text("· \(L10n.tr("updates.inline.brewAdopt", token))").foregroundStyle(Theme.detail)
          case .masUpgrade:
            Text("· \(L10n.tr("updates.inline.mas"))").foregroundStyle(Theme.detail)
          case .sparkleDirect:
            Text("· \(L10n.tr("updates.inline.sparkle"))").foregroundStyle(Theme.detail)
          case .openExternal:
            EmptyView()
          }
        }
      }
      .font(.system(size: 11.5).monospacedDigit())
      .lineLimit(1)

    case .upToDate(let ver, _, let note, let adoptable):
      Text(
        note
          ?? (adoptable.map {
            L10n.tr("updates.inline.upToDateAdoptable", ver ?? item.version ?? "—", $0)
          }
            ?? L10n.tr("updates.inline.upToDate", ver ?? item.version ?? "—"))
      )
      .font(.system(size: 11.5))
      .foregroundStyle(Theme.safeEmerald)
      .lineLimit(1)

    case .pinned(let latest, _, let token, _):
      Text(
        latest.map {
          L10n.tr("updates.inline.pinnedWithLatest", item.version ?? "—", token, $0)
        }
          ?? L10n.tr("updates.inline.pinned", item.version ?? "—", token)
      )
      .font(.system(size: 11.5))
      .foregroundStyle(Theme.brewAmber)
      .lineLimit(1)

    case .ignored(let latest, _, let rule):
      Text(
        latest.map { L10n.tr("updates.inline.ignoredWithLatest", rule.displaySummary, $0) }
          ?? rule.displaySummary
      )
      .font(.system(size: 11.5))
      .foregroundStyle(Theme.detail)
      .lineLimit(1)

    case .unsupported(let reason):
      Text(reason)
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.detail)
        .lineLimit(1)

    default:
      EmptyView()
    }
  }

  @ViewBuilder
  private func rowTrailingActions(
    item: SoftwareItem, status: SoftwareUpdateStatus, itemState: BrewUpgradeItemState?
  ) -> some View {
    HStack(spacing: 6) {
      switch itemState {
      case .running(let stage, let progress):
        HStack(spacing: 5) {
          ProgressView().controlSize(.mini)
          Text("\(stage) \(Int(progress * 100))%")
            .font(.system(size: 11.5, weight: .semibold).monospacedDigit())
            .foregroundStyle(Theme.accentBlue)
        }
        .padding(.horizontal, 10)
        .frame(height: 28)
        .background(Theme.accentBlue.opacity(scheme == .dark ? 0.24 : 0.14), in: Capsule())
        .overlay(Capsule().strokeBorder(Theme.accentBlue.opacity(0.32), lineWidth: 0.7))

      case .queued(let position, let total):
        HStack(spacing: 5) {
          Image(systemName: "clock").font(.system(size: 10.5))
          Text(L10n.tr("updates.state.queued", position, total))
            .font(.system(size: 11.5, weight: .medium).monospacedDigit())
        }
        .foregroundStyle(Theme.detail)
        .padding(.horizontal, 10)
        .frame(height: 28)
        .background(Theme.field, in: Capsule())

      case .succeeded:
        HStack(spacing: 4) {
          Image(systemName: "checkmark.circle.fill").font(.system(size: 11.5))
          Text(L10n.tr("updates.state.succeeded")).font(.system(size: 11.5, weight: .semibold))
        }
        .foregroundStyle(Theme.safeEmerald)
        .padding(.horizontal, 10)
        .frame(height: 28)
        .background(Theme.safeEmerald.opacity(0.12), in: Capsule())

      case .failed(let message):
        if item.brewToken != nil || status.executionPlan.isRouteABrewAdopt {
          Button {
            store.requestOpenUpgradeInTerminal(for: item)
          } label: {
            Text(L10n.tr("updates.state.terminal")).font(.system(size: 11.5, weight: .medium))
          }
          .buttonStyle(MacButtonStyle(.secondary))
          .help(L10n.tr("updates.state.terminalTooltip"))
        } else if case .updateAvailable(_, _, _, _, let actionURL, _) = status, let actionURL {
          Button {
            MacOSHostServices.openExternalURL(actionURL)
          } label: {
            Text(L10n.tr("updates.state.manualDownload")).font(.system(size: 11.5, weight: .medium))
          }
          .buttonStyle(MacButtonStyle(.secondary))
        }

        Button {
          store.focusedUpdateAppID = item.id
          store.requestUpgradeConfirmation(for: [item])
        } label: {
          HStack(spacing: 4) {
            Image(systemName: "exclamationmark.triangle.fill").font(.system(size: 10.5))
            Text(L10n.tr("updates.state.retry")).font(.system(size: 11.5, weight: .semibold))
          }
          .foregroundStyle(Theme.dangerCoral)
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .disabled(store.isUpgrading)
        .help(message)

      case .cancelled, .none:
        switch status {
        case .updateAvailable(_, let ch, _, _, let actionURL, let execution):
          Button {
            store.focusedUpdateAppID = item.id
            if execution.supportsInAppUpgrade {
              store.requestUpgradeConfirmation(for: [item])
            } else if let actionURL {
              MacOSHostServices.openExternalURL(actionURL)
            } else if ch == .appStore, let fallback = URL(string: "macappstore://showUpdatesPage") {
              MacOSHostServices.openExternalURL(fallback)
            }
          } label: {
            Text(actionButtonTitle(for: ch, execution: execution))
              .font(.system(size: 12, weight: .medium))
          }
          .buttonStyle(MacButtonStyle(.secondary))
          .disabled(store.isUpgrading && execution.supportsInAppUpgrade)

        case .upToDate(_, _, _, let adoptableToken) where adoptableToken != nil:
          if let token = adoptableToken, store.isHomebrewInstalled {
            Button(L10n.tr("updates.action.adopt")) {
              store.focusedUpdateAppID = item.id
              store.requestAdoptUpToDateCask(for: item, token: token)
            }
            .buttonStyle(MacButtonStyle(.secondary))
            .font(.system(size: 11.5, weight: .medium))
            .disabled(store.isUpgrading)
            .help(L10n.tr("updates.action.adoptTooltip", token))
          }

        case .pinned:
          Button(L10n.tr("updates.action.unpin")) {
            Task { await store.toggleBrewPin(for: item) }
          }
          .buttonStyle(MacButtonStyle(.secondary))
          .font(.system(size: 11.5, weight: .medium))
          .disabled(store.isUpgrading)

        case .ignored:
          Button(L10n.tr("updates.action.restoreAlert")) {
            Task { await store.restoreIgnoredRule(for: item) }
          }
          .buttonStyle(MacButtonStyle(.secondary))
          .font(.system(size: 11.5, weight: .medium))

        default:
          EmptyView()
        }
      }

      if item.source != .system && itemState == nil {
        rowRuleMenu(item: item, status: status)
      }
    }
  }

  @ViewBuilder
  private func rowRuleMenu(item: SoftwareItem, status: SoftwareUpdateStatus) -> some View {
    let canPin =
      (item.source == .homebrewFormula || item.source == .homebrewCask) && item.brewToken != nil
    let canIgnore = status.isUpdateAvailable
    let hasIgnoreRule = store.updateRulesStore.rule(for: item.stableRuleKey) != nil

    if canPin || canIgnore || hasIgnoreRule {
      Menu {
        if canPin {
          Button(
            item.isPinned ? L10n.tr("updates.menu.unpin") : L10n.tr("updates.menu.pin"),
            systemImage: item.isPinned ? "pin.slash" : "pin"
          ) {
            Task { await store.toggleBrewPin(for: item) }
          }
        }
        if case .updateAvailable(let latest, _, _, _, _, _) = status {
          Button(L10n.tr("updates.menu.skipVersion", latest), systemImage: "forward.end") {
            Task { await store.ignoreCurrentUpdateVersion(for: item) }
          }
          Button(L10n.tr("updates.menu.ignoreAll"), systemImage: "bell.slash") {
            Task { await store.ignoreAllUpdates(for: item) }
          }
        }
        if hasIgnoreRule {
          Divider()
          Button(L10n.tr("updates.menu.restore"), systemImage: "bell") {
            Task { await store.restoreIgnoredRule(for: item) }
          }
        }
      } label: {
        Image(systemName: "ellipsis.circle")
          .font(.system(size: 14))
          .foregroundStyle(Theme.detail)
          .frame(width: 24, height: 24)
          .contentShape(Circle())
      }
      .menuStyle(.borderlessButton)
      .menuIndicator(.hidden)
      .fixedSize()
      .accessibilityLabel(L10n.tr("updates.menu.accessibility"))
      .help(L10n.tr("updates.menu.accessibility"))
    }
  }

  // MARK: - Right Update Detail & Live Terminal Stream

  private var rightDetailAndStreamPanel: some View {
    let shape = RoundedRectangle(cornerRadius: 24, style: .continuous)
    return VStack(alignment: .leading, spacing: 14) {
      if let item = focusedItem {
        let status = store.updateStatus(for: item)
        HStack(spacing: 12) {
          SoftwareIcon(item: item, size: 48)
          VStack(alignment: .leading, spacing: 3) {
            Text(item.name)
              .font(.system(size: 16, weight: .semibold))
              .lineLimit(1)
            Text(detailSubtitle(for: item, status: status))
              .font(.system(size: 11.5))
              .foregroundStyle(Theme.detail)
            if case .updateAvailable(let latest, _, _, _, _, _) = status {
              Text("\(item.version ?? "—") → \(latest)")
                .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                .foregroundStyle(Theme.accentBlue)
                .padding(.horizontal, 8)
                .padding(.vertical, 2)
                .background(Theme.selection, in: Capsule())
            }
          }
        }

        VStack(alignment: .leading, spacing: 6) {
          HStack {
            Text(L10n.tr("updates.detail.releaseNotes"))
              .font(.system(size: 12.5, weight: .semibold))
            Spacer()
            if (item.brewToken != nil || status.executionPlan.isRouteABrewAdopt)
              && status.isUpdateAvailable
            {
              Button(L10n.tr("common.openInTerminal")) {
                store.requestOpenUpgradeInTerminal(for: item)
              }
              .buttonStyle(MacButtonStyle(.link))
              .font(.system(size: 11.5))
              .help(L10n.tr("updates.detail.terminalTooltip"))
            }
          }
          ScrollView {
            Text(releaseNotesText(for: item, status: status))
              .font(.system(size: 12))
              .foregroundStyle(Theme.detail)
              .frame(maxWidth: .infinity, alignment: .leading)
          }
          .frame(maxHeight: 110)
        }
        .padding(12)
        .background(
          Theme.paper.opacity(scheme == .dark ? 0.55 : 0.72),
          in: RoundedRectangle(cornerRadius: 14, style: .continuous))
      }

      // Live Upgrade Streaming Terminal Card
      VStack(alignment: .leading, spacing: 8) {
        HStack {
          Text(L10n.tr("updates.detail.logTitle"))
            .font(.system(size: 12.5, weight: .semibold))
          Spacer()
          if store.isUpgrading {
            if store.upgradeTotalCount > 1 {
              Text(
                L10n.tr(
                  "updates.detail.logProgress",
                  store.upgradeCompletedCount,
                  store.upgradeTotalCount,
                  Int(store.operationProgress * 100)
                )
              )
              .font(.system(size: 11.5, weight: .semibold).monospacedDigit())
              .foregroundStyle(Theme.accentBlue)
            } else {
              Text("\(Int(store.operationProgress * 100))%")
                .font(.system(size: 11.5, weight: .semibold).monospacedDigit())
                .foregroundStyle(Theme.accentBlue)
            }
          }
        }

        VStack(alignment: .leading, spacing: 8) {
          ScrollViewReader { proxy in
            ScrollView {
              LazyVStack(alignment: .leading, spacing: 3) {
                if store.operationLogs.isEmpty {
                  Text(L10n.tr("updates.detail.logPlaceholder"))
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(Color.white.opacity(0.55))
                } else {
                  ForEach(store.operationLogs) { entry in
                    Text(entry.line)
                      .font(.system(size: 11, design: .monospaced))
                      .foregroundStyle(logColor(for: entry))
                      .textSelection(.enabled)
                      .id(entry.id)
                  }
                }
              }
              .frame(maxWidth: .infinity, alignment: .leading)
            }
            .onChange(of: store.operationLogs.count) {
              if let last = store.operationLogs.last {
                proxy.scrollTo(last.id, anchor: .bottom)
              }
            }
          }

          if store.isUpgrading {
            if let liveStatus = store.activeUpgradeStatusText, !liveStatus.isEmpty {
              Text(liveStatus)
                .font(.system(size: 10.5, design: .monospaced))
                .foregroundStyle(Color(red: 0.56, green: 0.85, blue: 1.0))
                .lineLimit(2)
            }
            ProgressView(value: store.operationProgress)
              .progressViewStyle(.linear)
              .tint(Theme.primaryButton)
          }

          HStack {
            if store.isUpgrading {
              Button(L10n.tr("updates.detail.cancelTask")) {
                store.requestCancelActiveUpgrade()
              }
              .buttonStyle(.plain)
              .font(.system(size: 11, weight: .semibold))
              .foregroundStyle(Color(red: 1.0, green: 0.58, blue: 0.55))
              .padding(.horizontal, 10)
              .padding(.vertical, 4)
              .background(Color.white.opacity(0.10), in: Capsule())
            }
            Spacer()
            Button {
              let allText = store.operationLogs.map(\.line).joined(separator: "\n")
              NSPasteboard.general.clearContents()
              NSPasteboard.general.setString(allText, forType: .string)
            } label: {
              Image(systemName: "doc.on.doc")
                .font(.system(size: 11.5))
                .foregroundStyle(Color.white.opacity(0.75))
            }
            .buttonStyle(.plain)
            .disabled(store.operationLogs.isEmpty)
            .help(L10n.tr("updates.detail.copyLogs"))
          }
        }
        .padding(12)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(
          Color(red: 0.11, green: 0.125, blue: 0.165),
          in: RoundedRectangle(cornerRadius: 14, style: .continuous))
      }
      .frame(maxHeight: .infinity)
    }
    .padding(16)
    .background {
      ZStack {
        shape.fill(.thinMaterial)
        shape.fill(Theme.soft.opacity(scheme == .dark ? 0.72 : 0.78))
      }
    }
    .clipShape(shape)
    .overlay(shape.strokeBorder(Theme.edge, lineWidth: 0.8))
  }

  private func logColor(for entry: OperationLogEvent) -> Color {
    if entry.succeeded == true { return Color(red: 0.43, green: 0.90, blue: 0.67) }
    if entry.succeeded == false { return Color(red: 1.0, green: 0.58, blue: 0.55) }
    if entry.stream == "progress" { return Color(red: 0.56, green: 0.85, blue: 1.0) }
    if entry.stream == "status" { return Color(red: 0.50, green: 0.75, blue: 1.0) }
    if entry.stream == "stderr" { return Color(red: 1.0, green: 0.80, blue: 0.48) }
    return Color.white.opacity(0.88)
  }

  private func routeBadgeTitle(for status: SoftwareUpdateStatus) -> String {
    switch status {
    case .pinned: return L10n.tr("software.pill.pinned")
    case .ignored: return L10n.tr("software.pill.ignored")
    default:
      switch status.executionPlan {
      case .brewCaskAdopt(_, _, let force):
        return force ? L10n.tr("updates.badge.brewAdopt") : L10n.tr("updates.badge.adoptClean")
      case .masUpgrade: return L10n.tr("updates.badge.mas")
      case .sparkleDirect: return L10n.tr("updates.badge.sparkle")
      default: return status.channel.displayName
      }
    }
  }

  private func routeBadgeColor(for status: SoftwareUpdateStatus) -> Color {
    switch status {
    case .pinned: return Theme.brewAmber
    case .ignored: return Theme.detail
    default:
      switch status.executionPlan {
      case .brewCaskAdopt: return Theme.accentBlue
      case .masUpgrade: return Theme.storeIndigo
      case .sparkleDirect: return Theme.caskViolet
      default: return Theme.detail
      }
    }
  }

  private func routeBadgeBackground(for status: SoftwareUpdateStatus) -> Color {
    switch status {
    case .pinned: return Theme.brewAmber.opacity(0.13)
    case .ignored: return Theme.field
    default:
      switch status.executionPlan {
      case .brewCaskAdopt: return Theme.accentBlue.opacity(0.12)
      case .masUpgrade: return Theme.storeIndigo.opacity(0.12)
      case .sparkleDirect: return Theme.caskViolet.opacity(0.12)
      default: return Theme.field
      }
    }
  }

  private func routeBadgeHelp(for status: SoftwareUpdateStatus) -> String {
    switch status.executionPlan {
    case .brewCaskAdopt(let token, _, _):
      return L10n.tr("updates.badge.helpAdopt", token)
    case .masUpgrade:
      return L10n.tr("updates.badge.helpMas")
    case .sparkleDirect:
      return L10n.tr("updates.badge.helpSparkle")
    default:
      return status.channel.displayName
    }
  }

  private func actionButtonTitle(for channel: UpdateCheckChannel, execution: UpdateExecutionPlan)
    -> String
  {
    switch execution {
    case .brewUpgrade: L10n.tr("updates.action.upgrade")
    case .brewCaskAdopt: L10n.tr("updates.action.adoptUpgrade")
    case .masUpgrade: L10n.tr("updates.action.masUpgrade")
    case .sparkleDirect: L10n.tr("updates.action.sparkle")
    case .openExternal:
      channel == .appStore
        ? L10n.tr("updates.action.openStore") : L10n.tr("updates.action.download")
    }
  }

  private func detailSubtitle(for item: SoftwareItem, status: SoftwareUpdateStatus) -> String {
    if let token = item.brewToken {
      return "\(item.sourceTitle) · \(token)"
    }
    switch status.executionPlan {
    case .brewCaskAdopt(let token, _, _):
      return L10n.tr("updates.subtitle.adopt", item.sourceTitle, token)
    case .masUpgrade:
      return L10n.tr("updates.subtitle.mas", item.sourceTitle)
    case .sparkleDirect:
      return L10n.tr("updates.subtitle.sparkle", item.sourceTitle)
    default: return item.sourceTitle
    }
  }

  private func releaseNotesText(for item: SoftwareItem, status: SoftwareUpdateStatus) -> String {
    switch status {
    case .updateAvailable(let latest, let ch, let notes, _, _, let execution):
      let routeNote: String =
        switch execution {
        case .brewUpgrade(let token, let isCask):
          isCask
            ? L10n.tr("updates.notes.brewCask", token, latest)
            : L10n.tr("updates.notes.brewFormula", token, latest)
        case .brewCaskAdopt(let token, _, _):
          L10n.tr("updates.notes.brewAdopt", token, latest)
        case .masUpgrade:
          L10n.tr("updates.notes.mas", latest)
        case .sparkleDirect:
          L10n.tr("updates.notes.sparkle", latest)
        case .openExternal:
          ch == .appStore
            ? L10n.tr("updates.notes.appStoreExternal", latest)
            : L10n.tr("updates.notes.external", latest)
        }
      if let notes, !notes.isEmpty {
        return "\(notes)\n\n\(routeNote)"
      }
      return routeNote
    case .upToDate(_, _, let note, let adoptable):
      if adoptable != nil {
        return L10n.tr("updates.notes.upToDateAdoptable")
      }
      return note ?? L10n.tr("updates.notes.upToDate")
    case .pinned(let latest, _, let token, _):
      if let latest {
        return L10n.tr("updates.notes.pinnedWithLatest", token, latest)
      }
      return L10n.tr("updates.notes.pinned", token)
    case .ignored(_, _, let rule):
      return L10n.tr("updates.notes.ignored", rule.displaySummary)
    case .unsupported(let reason):
      return reason
    case .systemManaged:
      return L10n.tr("updates.notes.system")
    default:
      return L10n.tr("updates.notes.default")
    }
  }

  // MARK: - Sticky Bottom Batch Action Bar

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
