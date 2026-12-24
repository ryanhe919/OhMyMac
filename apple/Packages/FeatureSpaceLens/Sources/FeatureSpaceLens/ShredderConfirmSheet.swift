// 文件粉碎机高危双因子二次确认弹窗，强制要求勾选 APFS 限制声明并手动键入确认短语。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示粉碎影响范围、APFS CoW 勾选确认与手动键入 `SHRED`/`粉碎` 门控的高危确认弹窗视图。
public struct ShredderConfirmSheet: View {
  @Bindable private var store: ShredderStore

  /// 使用文件粉碎机状态容器初始化高危确认弹窗视图。
  public init(store: ShredderStore) {
    self.store = store
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 0) {
      headerSection
        .padding(.bottom, 14)

      warningSummaryBox
        .padding(.bottom, 12)

      targetPreviewList
        .padding(.bottom, 14)

      doubleConfirmationGates
        .padding(.bottom, 14)

      MacRule()

      footerActionRow
        .padding(.top, 14)
    }
    .padding(.horizontal, 24)
    .padding(.top, 22)
    .padding(.bottom, 18)
    .frame(width: 580)
    .macSheetSurface()
    .interactiveDismissDisabled(store.isShredding)
    .overlay(alignment: .topTrailing) {
      Button {
        store.dismissConfirmationSheet()
      } label: {
        Image(systemName: "xmark")
          .font(.system(size: 11, weight: .semibold))
          .foregroundStyle(Theme.ink.opacity(0.78))
          .frame(width: 26, height: 26)
          .background(Theme.soft, in: Circle())
          .overlay(Circle().strokeBorder(Theme.edge, lineWidth: 0.8))
          .contentShape(Circle())
      }
      .buttonStyle(.plain)
      .accessibilityLabel(L10n.tr("common.cancel"))
      .help(L10n.tr("common.cancel"))
      .padding(14)
      .disabled(store.isShredding)
    }
  }

  private var headerSection: some View {
    HStack(spacing: 14) {
      ZStack {
        RoundedRectangle(cornerRadius: 14, style: .continuous)
          .fill(Theme.dangerCoral.opacity(0.16))
          .frame(width: 48, height: 48)
        Image(systemName: "flame.fill")
          .font(.system(size: 22, weight: .semibold))
          .foregroundStyle(Theme.dangerCoral)
      }

      VStack(alignment: .leading, spacing: 4) {
        Text(L10n.tr("shredder.confirm.title"))
          .font(.system(size: 17.5, weight: .semibold))
        Text(L10n.tr("shredder.confirm.subtitle"))
          .font(.system(size: 12.5))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
      Spacer()
    }
  }

  private var warningSummaryBox: some View {
    VStack(alignment: .leading, spacing: 6) {
      warningLine(
        icon: "exclamationmark.octagon.fill",
        tint: Theme.dangerCoral,
        text: L10n.tr(
          "shredder.confirm.scopeSummary",
          Int64(store.activeConfirmTargets.count),
          SpaceLensFormatting.formatBytes(store.confirmedTotalBytes),
          store.activeConfirmOverwriteMode.displayName
        )
      )

      if store.confirmedLockedCount > 0 {
        warningLine(
          icon: "lock.open.fill",
          tint: Theme.brewAmber,
          text: L10n.tr("shredder.confirm.unlockNotice", Int64(store.confirmedLockedCount))
        )
      }

      if store.confirmedInUseCount > 0 {
        warningLine(
          icon: "exclamationmark.triangle.fill",
          tint: Theme.brewAmber,
          text: L10n.tr("shredder.confirm.inUseNotice", Int64(store.confirmedInUseCount))
        )
      }

      warningLine(
        icon: "info.circle.fill",
        tint: Theme.brewAmber,
        text: L10n.tr("shredder.cow.body")
      )
    }
    .padding(12)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(
      Theme.dangerCoral.opacity(0.09),
      in: RoundedRectangle(cornerRadius: 12, style: .continuous)
    )
    .overlay(
      RoundedRectangle(cornerRadius: 12, style: .continuous)
        .strokeBorder(Theme.dangerCoral.opacity(0.24), lineWidth: 0.8)
    )
  }

  /// 渲染确认框中的单行高危提示信息。
  private func warningLine(icon: String, tint: Color, text: String) -> some View {
    HStack(alignment: .top, spacing: 8) {
      Image(systemName: icon)
        .font(.system(size: 12))
        .foregroundStyle(tint)
        .padding(.top, 1.5)
      Text(text)
        .font(.system(size: 12))
        .foregroundStyle(Theme.ink)
        .fixedSize(horizontal: false, vertical: true)
    }
  }

  private var targetPreviewList: some View {
    OhMyMacScrollView(trailingInset: 0) {
      MacGroup(cornerRadius: 12, horizontalPadding: 12) {
        ForEach(Array(store.activeConfirmTargets.enumerated()), id: \.element.id) { index, target in
          if index > 0 {
            MacRule()
          }
          HStack(spacing: 8) {
            Image(systemName: target.kind.systemImage)
              .font(.system(size: 12))
              .foregroundStyle(Theme.detail)
            TruncatedTooltipText(
              target.name,
              font: .system(size: 12.5, weight: .medium),
              color: Theme.ink
            )
            Spacer(minLength: 6)
            Text(SpaceLensFormatting.formatBytes(target.sizeBytes))
              .font(.system(size: 11.5))
              .monospacedDigit()
              .foregroundStyle(Theme.detail)
          }
          .padding(.vertical, 7)
        }
      }
    }
    .frame(maxHeight: 132)
  }

  private var doubleConfirmationGates: some View {
    VStack(alignment: .leading, spacing: 10) {
      Toggle(isOn: $store.apfsDisclaimerAcknowledged) {
        Text(L10n.tr("shredder.confirm.cowCheckbox"))
          .font(.system(size: 12, weight: .medium))
          .foregroundStyle(Theme.ink)
          .fixedSize(horizontal: false, vertical: true)
      }
      .toggleStyle(.checkbox)
      .disabled(store.isShredding)

      VStack(alignment: .leading, spacing: 5) {
        Text(L10n.tr("shredder.confirm.phraseLabel"))
          .font(.system(size: 12, weight: .semibold))
          .foregroundStyle(Theme.ink)

        TextField(
          L10n.tr("shredder.confirm.phrasePlaceholder"),
          text: $store.confirmationInput
        )
        .textFieldStyle(.roundedBorder)
        .font(.system(size: 13, design: .monospaced))
        .disabled(store.isShredding)
      }
    }
  }

  private var footerActionRow: some View {
    HStack(spacing: 10) {
      if store.isShredding {
        ProgressView(value: store.shredProgressFraction)
          .progressViewStyle(.linear)
          .tint(Theme.dangerCoral)
          .frame(width: 140)
      }
      Spacer()

      if store.isShredding {
        Button(L10n.tr("shredder.action.cancelShred")) {
          store.cancelShred()
        }
        .buttonStyle(MacButtonStyle(.secondary))
      } else {
        Button(L10n.tr("common.cancel")) {
          store.dismissConfirmationSheet()
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .keyboardShortcut(.cancelAction)
      }

      Button {
        Task {
          await store.executeConfirmedShred()
        }
      } label: {
        HStack(spacing: 6) {
          if store.isShredding {
            ProgressView().controlSize(.small)
          }
          Text(
            store.isShredding
              ? L10n.tr("shredder.confirm.executing")
              : L10n.tr("shredder.confirm.executeButton")
          )
        }
      }
      .buttonStyle(MacButtonStyle(.destructive))
      .disabled(!store.canConfirmShred)
    }
  }
}
