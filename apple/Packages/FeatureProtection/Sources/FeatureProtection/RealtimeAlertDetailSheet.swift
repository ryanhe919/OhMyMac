// 实时恶意软件威胁告警详情与一键安全隔离确认弹窗视图，经由 ProtectionDashboardView 统一路由展示。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示单条实时威胁告警的完整路径、SHA-256 摘要、命中特征与一键隔离/加白处置按钮的弹窗视图。
public struct RealtimeAlertDetailSheet: View {
  let alert: RealtimeMalwareAlert
  let isExecuting: Bool
  let errorMessage: String?
  let onQuarantine: () -> Void
  let onWhitelistAndDismiss: () -> Void
  let onRevealFinder: () -> Void
  let onClose: () -> Void

  @Environment(\.aiReviewCoordinator) private var aiCoordinator
  @Environment(\.aiConfigActions) private var aiConfigActions

  /// 初始化实时威胁告警详情审查弹窗视图。
  public init(
    alert: RealtimeMalwareAlert,
    isExecuting: Bool,
    errorMessage: String? = nil,
    onQuarantine: @escaping () -> Void,
    onWhitelistAndDismiss: @escaping () -> Void,
    onRevealFinder: @escaping () -> Void,
    onClose: @escaping () -> Void
  ) {
    self.alert = alert
    self.isExecuting = isExecuting
    self.errorMessage = errorMessage
    self.onQuarantine = onQuarantine
    self.onWhitelistAndDismiss = onWhitelistAndDismiss
    self.onRevealFinder = onRevealFinder
    self.onClose = onClose
  }

  private var severityTint: Color {
    ProtectionFormatting.malwareSeverityTint(alert.threat.severity)
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      headerSection

      metadataSection

      if !alert.threat.matchedIndicators.isEmpty {
        indicatorsSection
      }

      if let aiCoordinator {
        ProtectionRealtimeAIReviewSection(
          alert: alert,
          coordinator: aiCoordinator,
          configActions: aiConfigActions,
          isDisabled: isExecuting
        )
      }

      if !alert.threat.canQuarantine {
        protectedNoticeBanner
      }

      if let errorMessage {
        Text(errorMessage)
          .font(.system(size: 11.5, weight: .medium))
          .foregroundStyle(Theme.dangerCoral)
          .fixedSize(horizontal: false, vertical: true)
      }

      footerActions
    }
    .padding(20)
    .frame(width: 540)
    .foregroundStyle(Theme.ink)
  }

  private var headerSection: some View {
    VStack(alignment: .leading, spacing: 6) {
      HStack(spacing: 10) {
        Image(systemName: "exclamationmark.shield.fill")
          .font(.system(size: 20, weight: .semibold))
          .foregroundStyle(severityTint)
        Text(L10n.tr("malware.realtime.detail.title"))
          .font(.system(size: 16, weight: .semibold))
          .foregroundStyle(Theme.ink)
        Spacer()
        StatusBadge(alert.threat.severity.displayName, tint: severityTint)
        StatusBadge(alert.source.displayName, tint: Theme.accentBlue)
      }

      Text(L10n.tr("malware.realtime.detail.subtitle"))
        .font(.system(size: 12))
        .foregroundStyle(Theme.detail)
        .fixedSize(horizontal: false, vertical: true)
    }
  }

  private var metadataSection: some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 12, tint: severityTint) {
      VStack(alignment: .leading, spacing: 8) {
        detailRow(
          label: L10n.tr("malware.realtime.detail.familyRule"),
          value: "\(alert.threat.family) · \(alert.threat.ruleID)",
          monospaced: true
        )
        MacRule()
        detailRow(
          label: L10n.tr("malware.realtime.detail.filePath"),
          value: alert.threat.filePath,
          monospaced: true
        )
        MacRule()
        detailRow(
          label: L10n.tr("malware.realtime.detail.sha256"),
          value: alert.threat.sha256Hex,
          monospaced: true
        )
        MacRule()
        HStack(spacing: 16) {
          detailRow(
            label: L10n.tr("malware.realtime.detail.source"),
            value: "\(alert.source.displayName) · \(alert.threat.layer.displayName)",
            monospaced: false
          )
          Spacer(minLength: 8)
          detailRow(
            label: L10n.tr("malware.realtime.detail.detectedAt"),
            value: ProtectionFormatting.formatTimestamp(alert.detectedAtEpochSecs),
            monospaced: true
          )
        }
        MacRule()
        Text(alert.threat.description)
          .font(.system(size: 12))
          .foregroundStyle(Theme.ink.opacity(0.9))
          .fixedSize(horizontal: false, vertical: true)
      }
    }
  }

  private var indicatorsSection: some View {
    VStack(alignment: .leading, spacing: 6) {
      Text(L10n.tr("malware.realtime.detail.indicators"))
        .font(.system(size: 11.5, weight: .semibold))
        .foregroundStyle(Theme.detail)

      VStack(alignment: .leading, spacing: 4) {
        ForEach(alert.threat.matchedIndicators.prefix(4), id: \.self) { indicator in
          Text(indicator)
            .font(.system(size: 11, design: .monospaced))
            .foregroundStyle(Theme.ink)
            .lineLimit(1)
            .truncationMode(.middle)
            .help(indicator)
        }
      }
      .padding(10)
      .frame(maxWidth: .infinity, alignment: .leading)
      .background(Theme.panel.opacity(0.65), in: RoundedRectangle(cornerRadius: 8))
    }
  }

  private var protectedNoticeBanner: some View {
    let reason = alert.threat.protectionReason ?? alert.threat.filePath
    return HStack(spacing: 8) {
      Image(systemName: "lock.shield.fill")
        .foregroundStyle(Theme.brewAmber)
      Text(L10n.tr("malware.realtime.detail.protectedWarning", reason))
        .font(.system(size: 11.5, weight: .medium))
        .foregroundStyle(Theme.brewAmber)
        .fixedSize(horizontal: false, vertical: true)
    }
    .padding(10)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(Theme.brewAmber.opacity(0.12), in: RoundedRectangle(cornerRadius: 10))
  }

  private var footerActions: some View {
    HStack(spacing: 8) {
      GlassBubbleButton(
        nil,
        systemImage: "folder",
        tooltip: L10n.tr("malware.action.revealFinder"),
        isDisabled: isExecuting,
        action: onRevealFinder
      )
      .fixedSize()

      Spacer(minLength: 8)

      Button(L10n.tr("common.close"), action: onClose)
        .buttonStyle(MacButtonStyle(.secondary))
        .disabled(isExecuting)
        .fixedSize()

      Button(
        L10n.tr("malware.realtime.detail.whitelistAndDismiss"),
        action: onWhitelistAndDismiss
      )
      .buttonStyle(MacButtonStyle(.secondary))
      .disabled(isExecuting)
      .fixedSize()

      GlassBubbleButton(
        L10n.tr("malware.realtime.alert.quarantineNow"),
        systemImage: "lock.shield.fill",
        tint: Theme.dangerCoral,
        isProminent: true,
        isDisabled: isExecuting || !alert.threat.canQuarantine,
        action: onQuarantine
      )
      .fixedSize()
    }
  }

  /// 渲染单行标签与可悬浮预览完整内容的元数据字段行。
  private func detailRow(label: String, value: String, monospaced: Bool) -> some View {
    VStack(alignment: .leading, spacing: 2) {
      Text(label)
        .font(.system(size: 10.5, weight: .medium))
        .foregroundStyle(Theme.detail)
      Text(value)
        .font(monospaced ? .system(size: 11.5, design: .monospaced) : .system(size: 12))
        .foregroundStyle(Theme.ink)
        .lineLimit(1)
        .truncationMode(.middle)
        .help(value)
    }
  }
}
