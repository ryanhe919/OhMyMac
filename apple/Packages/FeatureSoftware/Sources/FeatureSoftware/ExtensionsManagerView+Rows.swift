// 扩展与插件单行卡片视图以及可逆移入废纸篓二次确认弹窗视图。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示单个系统扩展、插件或浏览器扩展元信息、作用域徽章与安全控制动作的行卡片。
struct ExtensionItemRow: View {
  let item: ExtensionItem
  let isToggling: Bool
  let onToggle: (Bool) -> Void
  let onReveal: () -> Void
  let onRequestRemove: () -> Void

  @Environment(\.aiReviewCoordinator) private var aiCoordinator

  var body: some View {
    GlassSurfaceCard(padding: 11, cornerRadius: 13) {
      HStack(spacing: 12) {
        categoryBadge

        VStack(alignment: .leading, spacing: 4) {
          titleLine
          metadataLine
          Text(item.path)
            .font(.system(size: 11, design: .monospaced))
            .foregroundStyle(Theme.detail)
            .lineLimit(1)
            .truncationMode(.middle)
            .help(item.path)
        }
        .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

        Text(formatExtensionBytes(item.sizeBytes))
          .font(.system(size: 12, weight: .medium))
          .monospacedDigit()
          .foregroundStyle(Theme.detail)
          .frame(minWidth: 58, alignment: .trailing)

        actionControls
      }
    }
  }

  private var categoryBadge: some View {
    Image(systemName: item.category.systemImage)
      .font(.system(size: 14, weight: .semibold))
      .foregroundStyle(categoryTint)
      .frame(width: 32, height: 32)
      .background(
        categoryTint.opacity(0.14),
        in: RoundedRectangle(cornerRadius: 9, style: .continuous)
      )
  }

  private var titleLine: some View {
    HStack(spacing: 6) {
      Text(item.name)
        .font(.system(size: 13.5, weight: .semibold))
        .foregroundStyle(Theme.ink)
        .lineLimit(1)
        .truncationMode(.tail)
        .help(item.name)

      if let version = item.version, !version.isEmpty {
        Text("v\(version)")
          .font(.system(size: 11, weight: .medium))
          .foregroundStyle(Theme.detail)
          .monospacedDigit()
      }

      StatusBadge(
        item.scope.displayName,
        systemImage: item.scope.systemImage,
        tint: scopeTint,
        maxWidth: 120
      )

      if let verdict = aiCoordinator?.verdict(for: item.id, in: .softwareExtensions) {
        SoftwareVerdictPopoverBadgeView(verdict: verdict, compact: true)
      }
    }
  }

  private var metadataLine: some View {
    HStack(spacing: 6) {
      StatusBadge(item.category.displayName, tint: categoryTint, maxWidth: 150)

      if let browser = item.browserName, !browser.isEmpty {
        StatusBadge(browser, systemImage: "globe", tint: Theme.storeIndigo, maxWidth: 130)
      } else if let host = item.hostAppName, !host.isEmpty {
        StatusBadge(host, systemImage: "app", tint: Theme.detail, maxWidth: 130)
      }

      if let point = item.extensionPoint, !point.isEmpty {
        Text(point)
          .font(.system(size: 11))
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
          .truncationMode(.middle)
          .help(point)
      }
    }
  }

  private var actionControls: some View {
    HStack(spacing: 8) {
      if item.isProtected {
        StatusBadge(
          L10n.tr("ext.badge.readOnly"),
          systemImage: "lock.fill",
          tint: Theme.detail,
          maxWidth: 110
        )
        .help(item.protectionReason ?? L10n.tr("ext.badge.readOnly"))
      } else if item.canToggle {
        if isToggling {
          ProgressView()
            .controlSize(.small)
            .frame(width: 38)
        } else {
          Toggle(
            "",
            isOn: Binding(
              get: { item.isEnabled },
              set: { onToggle($0) }
            )
          )
          .labelsHidden()
          .toggleStyle(.switch)
          .controlSize(.small)
          .help(L10n.tr("ext.action.toggleHelp"))
        }
      } else {
        StatusBadge(
          item.isEnabled ? L10n.tr("ext.badge.enabled") : L10n.tr("ext.badge.disabled"),
          tint: item.isEnabled ? Theme.safeEmerald : Theme.detail,
          maxWidth: 88
        )
      }

      Button(action: onReveal) {
        Image(systemName: "folder")
          .font(.system(size: 12.5, weight: .medium))
      }
      .buttonStyle(MacButtonStyle(.toolbar))
      .help(L10n.tr("ext.action.reveal"))
      .accessibilityLabel(L10n.tr("ext.action.reveal"))

      Button(action: onRequestRemove) {
        Image(systemName: item.isProtected ? "lock" : "trash")
          .font(.system(size: 12.5, weight: .medium))
          .foregroundStyle(item.canRemove && !item.isProtected ? Theme.dangerCoral : Theme.detail)
      }
      .buttonStyle(MacButtonStyle(.toolbar))
      .disabled(!item.canRemove || item.isProtected)
      .help(
        item.canRemove && !item.isProtected
          ? L10n.tr("ext.action.remove")
          : (item.protectionReason ?? L10n.tr("ext.badge.readOnly"))
      )
      .accessibilityLabel(L10n.tr("ext.action.remove"))
    }
  }

  private var categoryTint: Color {
    switch item.category {
    case .appExtensionAndWidget: Theme.accentBlue
    case .browserExtension: Theme.storeIndigo
    case .audioPlugin: Theme.caskViolet
    case .spotlightImporter, .quickLookPlugin: Theme.safeEmerald
    case .preferencePane, .inputMethod, .screenSaver: Theme.brewAmber
    }
  }

  private var scopeTint: Color {
    switch item.scope {
    case .user: Theme.accentBlue
    case .system: Theme.brewAmber
    case .appleBuiltIn: Theme.detail
    }
  }
}

/// 展示单个用户级插件移入系统废纸篓前的二次确认弹窗。
struct ExtensionRemovalConfirmationSheet: View {
  let request: ExtensionRemovalRequest
  let isRemoving: Bool
  let onConfirm: () -> Void
  let onCancel: () -> Void

  @Environment(\.aiReviewCoordinator) private var aiCoordinator

  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      HStack(spacing: 12) {
        Image(systemName: "trash.circle.fill")
          .font(.system(size: 32))
          .foregroundStyle(Theme.dangerCoral)
        VStack(alignment: .leading, spacing: 3) {
          Text(L10n.tr("ext.confirm.title"))
            .font(.system(size: 16, weight: .semibold))
          Text(L10n.tr("ext.confirm.subtitle"))
            .font(.system(size: 12.5))
            .foregroundStyle(Theme.detail)
        }
      }

      GlassSurfaceCard(padding: 12, cornerRadius: 12) {
        VStack(alignment: .leading, spacing: 8) {
          Text(request.item.name)
            .font(.system(size: 14, weight: .semibold))
          detailRow(
            label: L10n.tr("ext.confirm.categoryLabel"),
            value: "\(request.item.category.displayName) · \(request.item.scope.displayName)"
          )
          detailRow(
            label: L10n.tr("ext.confirm.sizeLabel"),
            value: formatExtensionBytes(request.item.sizeBytes)
          )
          detailRow(
            label: L10n.tr("ext.confirm.pathLabel"),
            value: request.item.path,
            monospaced: true
          )
        }
      }

      if let verdict = aiCoordinator?.verdict(for: request.item.id, in: .softwareExtensions) {
        AIReviewDetailCard(
          tone: SoftwareAIReviewSupport.tone(for: verdict.verdict),
          verdictLabel: verdict.verdict.displayName,
          confidence: verdict.confidence,
          providerCaption: SoftwareAIReviewSupport.providerCaption(for: verdict),
          summary: verdict.summary,
          rationale: verdict.rationale,
          suggestedAction: verdict.suggestedAction
        )
      }

      HStack {
        Spacer()
        Button(L10n.tr("common.cancel"), action: onCancel)
          .buttonStyle(MacButtonStyle(.secondary))
          .keyboardShortcut(.cancelAction)
          .disabled(isRemoving)

        Button(
          isRemoving ? L10n.tr("ext.confirm.removing") : L10n.tr("ext.confirm.button"),
          action: onConfirm
        )
        .buttonStyle(MacButtonStyle(.destructive))
        .disabled(isRemoving)
      }
    }
    .padding(22)
    .frame(width: 460)
    .macSheetSurface()
    .interactiveDismissDisabled(isRemoving)
  }

  /// 渲染确认弹窗内单行属性标签与值。
  private func detailRow(label: String, value: String, monospaced: Bool = false) -> some View {
    HStack(alignment: .top, spacing: 8) {
      Text(label)
        .font(.system(size: 12, weight: .medium))
        .foregroundStyle(Theme.detail)
        .frame(width: 68, alignment: .leading)
      Text(value)
        .font(monospaced ? .system(size: 11.5, design: .monospaced) : .system(size: 12))
        .foregroundStyle(Theme.ink)
        .lineLimit(2)
        .truncationMode(.middle)
        .help(value)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
  }
}
