// 软件更新中心列表行、状态明细与右侧操作控件视图。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

extension SoftwareUpdaterView {
  /// 渲染单条软件更新条目，包含勾选框、渠道标识与操作按钮。
  func updaterRow(_ item: SoftwareItem) -> some View {
    let status = store.updateStatus(for: item)
    let isFocused = focusedItem?.id == item.id
    let isChecked = store.selectedUpdateAppIDs.contains(item.id)
    let itemState = store.upgradeItemStates[item.id]

    return HStack(spacing: 10) {
      if status.isUpdateAvailable && status.supportsInAppUpgrade {
        rowSelectionButton(for: item, isChecked: isChecked)
      }

      SoftwareIcon(item: item, size: 36)

      VStack(alignment: .leading, spacing: 3) {
        rowHeaderBadges(for: item, status: status)
        statusDetailLine(for: item, status: status)
        rowProgressFeedback(for: itemState)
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

  /// 渲染更新列表行的批量勾选复选框按钮。
  private func rowSelectionButton(for item: SoftwareItem, isChecked: Bool) -> some View {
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

  /// 渲染软件名称、更新路线胶囊与管理员权限标签。
  private func rowHeaderBadges(for item: SoftwareItem, status: SoftwareUpdateStatus) -> some View {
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
      if (item.requiresAdminUpgrade || status.requiresAdminExecution) && status.isUpdateAvailable {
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
  }

  /// 渲染正在升级时的实时进度文案或失败错误摘要。
  @ViewBuilder
  private func rowProgressFeedback(for itemState: BrewUpgradeItemState?) -> some View {
    if case .running = itemState,
      let liveText = store.activeUpgradeStatusText, !liveText.isEmpty
    {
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

  /// 渲染单条软件的版本对比或当前状态说明文案。
  @ViewBuilder
  func statusDetailLine(for item: SoftwareItem, status: SoftwareUpdateStatus) -> some View {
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

  /// 渲染软件更新行右侧的状态徽章、操作按钮与规则菜单。
  @ViewBuilder
  func rowTrailingActions(
    item: SoftwareItem, status: SoftwareUpdateStatus, itemState: BrewUpgradeItemState?
  ) -> some View {
    HStack(spacing: 6) {
      switch itemState {
      case .running, .queued, .succeeded:
        activeStateTrailingView(itemState: itemState)
      case .failed(let message):
        failedStateTrailingView(item: item, status: status, message: message)
      case .cancelled, .none:
        idleStateTrailingView(item: item, status: status)
      }

      if item.source != .system && itemState == nil {
        rowRuleMenu(item: item, status: status)
      }
    }
  }

  /// 渲染升级中、排队中与升级成功状态胶囊。
  @ViewBuilder
  private func activeStateTrailingView(itemState: BrewUpgradeItemState?) -> some View {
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

    default:
      EmptyView()
    }
  }

  /// 渲染升级失败后的终端回退、手动下载与重试操作按钮。
  @ViewBuilder
  private func failedStateTrailingView(
    item: SoftwareItem, status: SoftwareUpdateStatus, message: String
  ) -> some View {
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
  }

  /// 渲染空闲状态下的升级、纳管、解固定或恢复提醒操作按钮。
  @ViewBuilder
  private func idleStateTrailingView(
    item: SoftwareItem, status: SoftwareUpdateStatus
  ) -> some View {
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

  /// 渲染单条软件的固定版本与忽略更新规则菜单。
  @ViewBuilder
  func rowRuleMenu(item: SoftwareItem, status: SoftwareUpdateStatus) -> some View {
    let canPin =
      (item.source == .homebrewFormula || item.source == .homebrewCask) && item.brewToken != nil
    let canIgnore = status.isUpdateAvailable
    let isIgnoredStatus: Bool =
      switch status {
      case .ignored: true
      default: false
      }
    let hasIgnoreRule =
      isIgnoredStatus || store.updateRulesStore.rule(for: item.stableRuleKey) != nil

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
}
