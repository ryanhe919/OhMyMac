// 展示按应用批量撤销隐私权限前的二次确认表单、命令行预览与系统设置独占项提醒。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 引导用户在批量执行 tccutil 权限重置前核对目标服务与命令行清单的确认弹窗视图。
struct PermissionRevokeConfirmSheet: View {
  let request: PermissionBatchRevokeRequest
  let isExecuting: Bool
  let onOpenSystemSettings: (URL?) -> Void
  let onConfirm: () -> Void
  let onCancel: () -> Void

  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      headerSection
      revokableListSection

      if !request.settingsOnlyEntries.isEmpty {
        settingsOnlyNoticeSection
      }

      commandsPreviewSection

      HStack {
        Spacer()
        Button(L10n.tr("common.cancel"), action: onCancel)
          .buttonStyle(MacButtonStyle(.secondary))
          .disabled(isExecuting)
        Button(
          isExecuting
            ? L10n.tr("protection.confirm.executing")
            : L10n.tr("protection.confirm.execute", request.revokableEntries.count),
          action: onConfirm
        )
        .buttonStyle(MacButtonStyle(.destructive))
        .disabled(isExecuting || request.revokableEntries.isEmpty)
      }
    }
    .padding(22)
    .frame(width: 520)
    .macSheetSurface()
    .interactiveDismissDisabled(isExecuting)
  }

  private var headerSection: some View {
    HStack(alignment: .top, spacing: 12) {
      Image(systemName: "exclamationmark.shield.fill")
        .font(.system(size: 22, weight: .semibold))
        .foregroundStyle(Theme.dangerCoral)
        .frame(width: 40, height: 40)
        .background(
          Theme.dangerCoral.opacity(0.14),
          in: RoundedRectangle(cornerRadius: 11, style: .continuous)
        )

      VStack(alignment: .leading, spacing: 4) {
        Text(L10n.tr("protection.confirm.title"))
          .font(.system(size: 16, weight: .semibold))
          .foregroundStyle(Theme.ink)
        Text(
          L10n.tr(
            "protection.confirm.subtitle",
            request.app.displayName,
            request.revokableEntries.count
          )
        )
        .font(.system(size: 12.5))
        .foregroundStyle(Theme.detail)
        .fixedSize(horizontal: false, vertical: true)
      }
    }
  }

  private var revokableListSection: some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 14) {
      ScrollView {
        VStack(alignment: .leading, spacing: 8) {
          ForEach(request.revokableEntries) { entry in
            HStack(spacing: 8) {
              Image(systemName: entry.symbolName)
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(ProtectionFormatting.riskTint(entry.riskLevel))
                .frame(width: 18)
              Text(entry.serviceDisplayName)
                .font(.system(size: 12.5, weight: .medium))
                .foregroundStyle(Theme.ink)
              Spacer()
              StatusBadge(
                entry.scope.displayName,
                tint: ProtectionFormatting.scopeTint(entry.scope),
                maxWidth: 80
              )
              StatusBadge(
                entry.riskLevel.displayName,
                tint: ProtectionFormatting.riskTint(entry.riskLevel),
                maxWidth: 95
              )
            }
          }
        }
      }
      .frame(maxHeight: 180)
    }
  }

  private var settingsOnlyNoticeSection: some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 14, tint: Theme.brewAmber) {
      HStack(alignment: .center, spacing: 10) {
        Image(systemName: "info.circle.fill")
          .foregroundStyle(Theme.brewAmber)
        Text(
          L10n.tr("protection.confirm.settingsOnlyNotice", request.settingsOnlyEntries.count)
        )
        .font(.system(size: 12))
        .foregroundStyle(Theme.ink)
        .fixedSize(horizontal: false, vertical: true)
        Spacer(minLength: 6)
        Button(L10n.tr("protection.action.openSystemSettings")) {
          onOpenSystemSettings(request.settingsOnlyEntries.first?.settingsURL)
        }
        .buttonStyle(MacButtonStyle(.link))
        .fixedSize()
      }
    }
  }

  private var commandsPreviewSection: some View {
    VStack(alignment: .leading, spacing: 6) {
      Text(L10n.tr("protection.confirm.commandsHeader"))
        .font(.system(size: 11.5, weight: .semibold))
        .foregroundStyle(Theme.detail)

      ScrollView {
        VStack(alignment: .leading, spacing: 4) {
          ForEach(Array(request.commandPreviews.enumerated()), id: \.offset) { _, command in
            Text(command)
              .font(.system(size: 11, design: .monospaced))
              .foregroundStyle(Theme.ink)
              .textSelection(.enabled)
              .frame(maxWidth: .infinity, alignment: .leading)
          }
        }
        .padding(10)
      }
      .frame(maxHeight: 100)
      .background(Theme.field, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }
  }
}
