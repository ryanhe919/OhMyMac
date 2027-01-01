// 软件更新中心右侧详情面板、实时升级日志与渠道文案展示辅助。

import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

extension SoftwareUpdaterView {
  var rightDetailAndStreamPanel: some View {
    let shape = RoundedRectangle(cornerRadius: 24, style: .continuous)
    return VStack(alignment: .leading, spacing: 14) {
      if let item = focusedItem {
        focusedItemDetailCard(item)
      }
      liveLogStreamCard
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

  /// 渲染当前聚焦软件的版本详情与更新说明卡片。
  private func focusedItemDetailCard(_ item: SoftwareItem) -> some View {
    let status = store.updateStatus(for: item)
    return VStack(alignment: .leading, spacing: 14) {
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
        OhMyMacScrollView(trailingInset: 2) {
          releaseNotesBody(for: item, status: status)
            .padding(.trailing, 8)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(maxHeight: 138)
      }
      .padding(12)
      .background(
        Theme.paper.opacity(scheme == .dark ? 0.55 : 0.72),
        in: RoundedRectangle(cornerRadius: 14, style: .continuous))
    }
  }

  private var liveLogStreamCard: some View {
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

  /// 根据日志流类型与结果返回终端输出文本颜色。
  func logColor(for entry: OperationLogEvent) -> Color {
    if entry.succeeded == true { return Color(red: 0.43, green: 0.90, blue: 0.67) }
    if entry.succeeded == false { return Color(red: 1.0, green: 0.58, blue: 0.55) }
    if entry.stream == "progress" { return Color(red: 0.56, green: 0.85, blue: 1.0) }
    if entry.stream == "status" { return Color(red: 0.50, green: 0.75, blue: 1.0) }
    if entry.stream == "stderr" { return Color(red: 1.0, green: 0.80, blue: 0.48) }
    return Color.white.opacity(0.88)
  }

  /// 返回更新路线或规则状态的胶囊标题。
  func routeBadgeTitle(for status: SoftwareUpdateStatus) -> String {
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

  /// 返回更新路线胶囊的前景文字颜色。
  func routeBadgeColor(for status: SoftwareUpdateStatus) -> Color {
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

  /// 返回更新路线胶囊的背景填充颜色。
  func routeBadgeBackground(for status: SoftwareUpdateStatus) -> Color {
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

  /// 返回更新路线胶囊的悬停提示文案。
  func routeBadgeHelp(for status: SoftwareUpdateStatus) -> String {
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

  /// 返回不同更新执行方案对应的操作按钮标题。
  func actionButtonTitle(for channel: UpdateCheckChannel, execution: UpdateExecutionPlan) -> String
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

  /// 生成右侧详情卡片的渠道与包标识副标题。
  func detailSubtitle(for item: SoftwareItem, status: SoftwareUpdateStatus) -> String {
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

  /// 渲染当前软件的 Markdown 更新说明与升级途径注脚视图。
  @ViewBuilder
  func releaseNotesBody(for item: SoftwareItem, status: SoftwareUpdateStatus) -> some View {
    if case .updateAvailable(let latest, let ch, let notes, _, _, let execution) = status {
      let trimmedNotes = notes?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
      let routeNote = upgradeRouteNote(for: ch, latest: latest, execution: execution)
      VStack(alignment: .leading, spacing: 8) {
        if !trimmedNotes.isEmpty {
          MarkdownContentView(markdown: trimmedNotes, style: .compact)
            .equatable()
          MacRule()
        }
        Text(routeNote)
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
          .textSelection(.enabled)
      }
    } else {
      MarkdownContentView(
        markdown: releaseNotesText(for: item, status: status),
        style: .compact
      )
      .equatable()
    }
  }

  /// 生成指定更新渠道与执行计划对应的升级途径提示文案。
  private func upgradeRouteNote(
    for channel: UpdateCheckChannel,
    latest: String,
    execution: UpdateExecutionPlan
  ) -> String {
    switch execution {
    case .brewUpgrade(let token, let isCask):
      return isCask
        ? L10n.tr("updates.notes.brewCask", token, latest)
        : L10n.tr("updates.notes.brewFormula", token, latest)
    case .brewCaskAdopt(let token, _, _):
      return L10n.tr("updates.notes.brewAdopt", token, latest)
    case .masUpgrade:
      return L10n.tr("updates.notes.mas", latest)
    case .sparkleDirect:
      return L10n.tr("updates.notes.sparkle", latest)
    case .openExternal:
      return channel == .appStore
        ? L10n.tr("updates.notes.appStoreExternal", latest)
        : L10n.tr("updates.notes.external", latest)
    }
  }

  /// 组装当前软件的更新说明与升级途径提示文本。
  func releaseNotesText(for item: SoftwareItem, status: SoftwareUpdateStatus) -> String {
    switch status {
    case .updateAvailable(let latest, let ch, let notes, _, _, let execution):
      let routeNote = upgradeRouteNote(for: ch, latest: latest, execution: execution)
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
}
