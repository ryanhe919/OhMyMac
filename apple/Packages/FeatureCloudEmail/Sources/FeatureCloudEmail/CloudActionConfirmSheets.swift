// 提供严格分离的“仅移除本地副本（保留云端）”与“移入废纸篓（本地与云端同时删除）”双确认弹窗。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示冻结选区中可安全驱逐（已上传）与受保护阻断（未上传/冲突）条目的安全驱逐确认弹窗。
public struct CloudEvictConfirmSheet: View {
  let confirmation: CloudEvictConfirmation
  let isMutating: Bool
  let errorMessage: String?
  let onConfirm: () -> Void
  let onCancel: () -> Void

  /// 初始化安全驱逐确认弹窗视图。
  public init(
    confirmation: CloudEvictConfirmation,
    isMutating: Bool,
    errorMessage: String?,
    onConfirm: @escaping () -> Void,
    onCancel: @escaping () -> Void
  ) {
    self.confirmation = confirmation
    self.isMutating = isMutating
    self.errorMessage = errorMessage
    self.onConfirm = onConfirm
    self.onCancel = onCancel
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack(spacing: 12) {
        Image(systemName: "icloud.and.arrow.up.fill")
          .font(.system(size: 20, weight: .semibold))
          .foregroundStyle(Theme.safeEmerald)
          .frame(width: 40, height: 40)
          .background(
            Theme.safeEmerald.opacity(0.15),
            in: RoundedRectangle(cornerRadius: 12, style: .continuous)
          )

        VStack(alignment: .leading, spacing: 3) {
          Text(L10n.tr("cloud.evict.sheet.title"))
            .font(.system(size: 16, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Text(
            L10n.tr(
              "cloud.evict.sheet.subtitle",
              Int64(confirmation.safeRows.count),
              CloudFormatting.formatBytes(confirmation.estimatedReclaimBytes)
            )
          )
          .font(.system(size: 12.5))
          .foregroundStyle(Theme.detail)
        }
      }

      GlassSurfaceCard(padding: 12, cornerRadius: 13, tint: Theme.safeEmerald) {
        HStack(spacing: 10) {
          Image(systemName: "checkmark.shield.fill")
            .foregroundStyle(Theme.safeEmerald)
          Text(L10n.tr("cloud.evict.sheet.guarantee"))
            .font(.system(size: 12))
            .foregroundStyle(Theme.ink)
            .fixedSize(horizontal: false, vertical: true)
        }
      }

      ScrollView {
        VStack(alignment: .leading, spacing: 10) {
          if !confirmation.safeRows.isEmpty {
            sectionBlock(
              title: L10n.tr(
                "cloud.evict.sheet.safeSection", Int64(confirmation.safeRows.count)),
              tint: Theme.safeEmerald,
              rows: confirmation.safeRows
            )
          }
          if !confirmation.blockedRows.isEmpty {
            sectionBlock(
              title: L10n.tr(
                "cloud.evict.sheet.blockedSection", Int64(confirmation.blockedRows.count)),
              tint: Theme.brewAmber,
              rows: confirmation.blockedRows
            )
          }
        }
      }
      .frame(maxHeight: 240)

      if let errorMessage {
        GlassSurfaceCard(padding: 10, cornerRadius: 12, tint: Theme.dangerCoral) {
          HStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
              .foregroundStyle(Theme.dangerCoral)
            Text(errorMessage)
              .font(.system(size: 12))
              .foregroundStyle(Theme.ink)
          }
        }
      }

      HStack {
        Spacer()
        Button(L10n.tr("common.cancel")) {
          onCancel()
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .disabled(isMutating)

        Button(
          isMutating
            ? L10n.tr("cloud.evict.sheet.executing")
            : L10n.tr("cloud.evict.sheet.confirm", Int64(confirmation.safeRows.count))
        ) {
          onConfirm()
        }
        .buttonStyle(MacButtonStyle(.primary))
        .disabled(isMutating || confirmation.safeRows.isEmpty)
      }
    }
    .padding(20)
    .frame(width: 540)
    .macSheetSurface()
    .interactiveDismissDisabled(isMutating)
  }

  /// 渲染安全可驱逐或受保护阻断分组列表。
  private func sectionBlock(
    title: String,
    tint: Color,
    rows: [CloudEvictionPreflightRow]
  ) -> some View {
    VStack(alignment: .leading, spacing: 6) {
      Text(title)
        .font(.system(size: 12, weight: .semibold))
        .foregroundStyle(tint)

      MacGroup(cornerRadius: 12, horizontalPadding: 10) {
        ForEach(Array(rows.enumerated()), id: \.element.id) { index, row in
          if index > 0 {
            MacRule()
          }
          HStack(spacing: 8) {
            Image(
              systemName: row.canEvict
                ? "checkmark.circle.fill"
                : "exclamationmark.triangle.fill"
            )
            .foregroundStyle(tint)
            .font(.system(size: 13))

            VStack(alignment: .leading, spacing: 2) {
              TruncatedTooltipText(
                row.item.displayName,
                font: .system(size: 12.5, weight: .medium),
                color: Theme.ink
              )
              if let reason = row.check.blockReason {
                Text(reason.localizedDescription)
                  .font(.system(size: 11))
                  .foregroundStyle(Theme.brewAmber)
                  .lineLimit(2)
              } else {
                TruncatedTooltipText(
                  row.item.relativePath,
                  font: .system(size: 11),
                  color: Theme.detail,
                  truncationMode: .middle
                )
              }
            }
            .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

            Text(CloudFormatting.formatBytes(row.item.physicalBytes))
              .font(.system(size: 12, weight: .medium).monospacedDigit())
              .foregroundStyle(Theme.detail)
          }
          .padding(.vertical, 6)
        }
      }
    }
  }
}

/// 展示具有醒目同步删除警告与显式复选确认开关的“移入废纸篓（本地+云端删除）”弹窗。
public struct CloudDeleteConfirmSheet: View {
  let confirmation: CloudDeleteConfirmation
  let isMutating: Bool
  let errorMessage: String?
  let onConfirm: (Bool) -> Void
  let onCancel: () -> Void

  @State private var acknowledgedCloudLoss = false

  /// 初始化云端同步彻底删除确认弹窗视图。
  public init(
    confirmation: CloudDeleteConfirmation,
    isMutating: Bool,
    errorMessage: String?,
    onConfirm: @escaping (Bool) -> Void,
    onCancel: @escaping () -> Void
  ) {
    self.confirmation = confirmation
    self.isMutating = isMutating
    self.errorMessage = errorMessage
    self.onConfirm = onConfirm
    self.onCancel = onCancel
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack(spacing: 12) {
        Image(systemName: "trash.circle.fill")
          .font(.system(size: 22, weight: .semibold))
          .foregroundStyle(Theme.dangerCoral)
          .frame(width: 40, height: 40)
          .background(
            Theme.dangerCoral.opacity(0.15),
            in: RoundedRectangle(cornerRadius: 12, style: .continuous)
          )

        VStack(alignment: .leading, spacing: 3) {
          Text(L10n.tr("cloud.delete.sheet.title"))
            .font(.system(size: 16, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Text(
            L10n.tr(
              "cloud.delete.sheet.subtitle",
              Int64(confirmation.items.count),
              CloudFormatting.formatBytes(confirmation.estimatedLocalBytes)
            )
          )
          .font(.system(size: 12.5))
          .foregroundStyle(Theme.detail)
        }
      }

      GlassSurfaceCard(padding: 12, cornerRadius: 13, tint: Theme.dangerCoral, isHighlighted: true)
      {
        HStack(alignment: .top, spacing: 10) {
          Image(systemName: "exclamationmark.octagon.fill")
            .foregroundStyle(Theme.dangerCoral)
          Text(L10n.tr("cloud.delete.sheet.warning"))
            .font(.system(size: 12, weight: .medium))
            .foregroundStyle(Theme.ink)
            .fixedSize(horizontal: false, vertical: true)
        }
      }

      ScrollView {
        MacGroup(cornerRadius: 12, horizontalPadding: 10) {
          ForEach(Array(confirmation.items.enumerated()), id: \.element.id) { index, item in
            if index > 0 {
              MacRule()
            }
            HStack(spacing: 8) {
              Image(systemName: item.provider.systemImage)
                .font(.system(size: 12))
                .foregroundStyle(Theme.dangerCoral)
              VStack(alignment: .leading, spacing: 2) {
                TruncatedTooltipText(
                  item.displayName,
                  font: .system(size: 12.5, weight: .medium),
                  color: Theme.ink
                )
                TruncatedTooltipText(
                  "\(item.provider.displayName) · \(item.relativePath)",
                  font: .system(size: 11),
                  color: Theme.detail,
                  truncationMode: .middle
                )
              }
              .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)
              Text(
                item.isDataless
                  ? L10n.tr("cloud.badge.cloudOnlyZeroLocal")
                  : CloudFormatting.formatBytes(item.physicalBytes)
              )
              .font(.system(size: 11.5).monospacedDigit())
              .foregroundStyle(Theme.detail)
            }
            .padding(.vertical, 6)
          }
        }
      }
      .frame(maxHeight: 200)

      Toggle(isOn: $acknowledgedCloudLoss) {
        Text(L10n.tr("cloud.delete.sheet.ackToggle"))
          .font(.system(size: 12.5, weight: .medium))
          .foregroundStyle(Theme.ink)
      }
      .toggleStyle(.checkbox)
      .disabled(isMutating)

      if let errorMessage {
        GlassSurfaceCard(padding: 10, cornerRadius: 12, tint: Theme.dangerCoral) {
          HStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
              .foregroundStyle(Theme.dangerCoral)
            Text(errorMessage)
              .font(.system(size: 12))
              .foregroundStyle(Theme.ink)
          }
        }
      }

      HStack {
        Spacer()
        Button(L10n.tr("common.cancel")) {
          onCancel()
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .disabled(isMutating)

        Button(
          isMutating
            ? L10n.tr("cloud.delete.sheet.executing")
            : L10n.tr("cloud.delete.sheet.confirm", Int64(confirmation.items.count))
        ) {
          onConfirm(acknowledgedCloudLoss)
        }
        .buttonStyle(MacButtonStyle(.destructive))
        .disabled(isMutating || !acknowledgedCloudLoss)
      }
    }
    .padding(20)
    .frame(width: 540)
    .macSheetSurface()
    .interactiveDismissDisabled(isMutating)
  }
}
