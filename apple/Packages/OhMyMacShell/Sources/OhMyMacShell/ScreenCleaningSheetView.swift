// 屏幕清洁模式 Liquid Glass 启动面板视图，提供时长选择、双权限状态引导与安全提示。

import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 面向主窗口与未来菜单栏共享复用的屏幕清洁模式配置与启动弹窗视图。
public struct ScreenCleaningSheetView: View {
  @Bindable private var coordinator: ScreenCleaningCoordinator
  private let onClose: () -> Void
  @Environment(\.colorScheme) private var colorScheme
  @Environment(\.accessibilityReduceMotion) private var reduceMotion

  /// 使用共享屏幕清洁协调器与关闭回调初始化启动面板视图。
  public init(
    coordinator: ScreenCleaningCoordinator,
    onClose: @escaping () -> Void
  ) {
    self.coordinator = coordinator
    self.onClose = onClose
  }

  public var body: some View {
    ZStack {
      UnifiedAppBackdrop()

      VStack(alignment: .leading, spacing: 14) {
        headerBar
        durationSelectorCard
        permissionsCard
        if case .completed(let reason) = coordinator.state {
          completionBanner(reason: reason)
        }
        safetyNoteStrip
        Spacer(minLength: 0)
        actionFooter
      }
      .padding(.horizontal, 20)
      .padding(.top, 18)
      .padding(.bottom, 18)
    }
    .frame(width: 490)
    .frame(minHeight: 540)
    .ignoresSafeArea(.container, edges: .top)
    .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification))
    { _ in
      _ = coordinator.refreshEnvironment()
    }
  }

  private var headerBar: some View {
    let ready = coordinator.permissionStatus.canInterceptInput
    let iconTint = ready ? Theme.accentBlue : Theme.brewAmber
    return HStack(spacing: 12) {
      Image(systemName: "display")
        .font(.system(size: 17, weight: .semibold))
        .foregroundStyle(iconTint)
        .frame(width: 36, height: 36)
        .ohMyMacGlassBubble(
          tint: iconTint,
          isSelected: true,
          isInteractive: false,
          in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )

      VStack(alignment: .leading, spacing: 2) {
        Text(L10n.tr("screenCleaning.sheet.title"))
          .font(.system(size: 16.5, weight: .semibold, design: .rounded))
          .lineLimit(1)

        Text(L10n.tr("screenCleaning.sheet.subtitle"))
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.detail)
          .lineLimit(1)
          .truncationMode(.tail)
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      GlassBubbleButton(
        systemImage: "xmark",
        tooltip: L10n.tr("common.close"),
        fixedWidth: 30,
        action: onClose
      )
      .keyboardShortcut(.cancelAction)
    }
  }

  private var durationSelectorCard: some View {
    GlassSurfaceCard(padding: 14, cornerRadius: 16) {
      VStack(alignment: .leading, spacing: 10) {
        HStack {
          Label(L10n.tr("screenCleaning.sheet.durationTitle"), systemImage: "timer")
            .font(.system(size: 13, weight: .semibold))
            .foregroundStyle(Theme.ink)
          Spacer()
          StatusBadge(
            L10n.tr("screenCleaning.sheet.displayCount", coordinator.connectedDisplayCount),
            systemImage: "display",
            tint: Theme.accentBlue
          )
        }

        HStack(spacing: 8) {
          ForEach(ScreenCleaningDurationPreset.allCases) { preset in
            durationOptionButton(preset)
          }
        }
      }
    }
  }

  private var permissionsCard: some View {
    let status = coordinator.permissionStatus
    let ready = status.canInterceptInput
    return GlassSurfaceCard(
      padding: 14,
      cornerRadius: 16,
      tint: ready ? Theme.safeEmerald : Theme.brewAmber,
      isHighlighted: !ready
    ) {
      VStack(alignment: .leading, spacing: 10) {
        HStack(spacing: 8) {
          Text(L10n.tr("screenCleaning.sheet.permissionsTitle"))
            .font(.system(size: 13, weight: .semibold))
            .foregroundStyle(Theme.ink)
          StatusBadge(
            ready
              ? L10n.tr("screenCleaning.sheet.permissionsReady")
              : L10n.tr("screenCleaning.sheet.permissionsMissing"),
            systemImage: ready ? "checkmark.shield.fill" : "exclamationmark.shield.fill",
            tint: ready ? Theme.safeEmerald : Theme.brewAmber
          )
          Spacer()
          Button {
            _ = coordinator.refreshEnvironment()
          } label: {
            Label(
              L10n.tr("screenCleaning.sheet.refreshPermissions"),
              systemImage: "arrow.clockwise"
            )
            .font(.system(size: 11.5, weight: .medium))
          }
          .buttonStyle(MacButtonStyle(.link))
        }

        permissionRow(
          title: L10n.tr("screenCleaning.sheet.accessibilityTitle"),
          subtitle: L10n.tr("screenCleaning.sheet.accessibilityDesc"),
          granted: status.accessibilityGranted,
          onGrant: {
            coordinator.grantAccessibilityPermission()
          }
        )

        MacRule()

        permissionRow(
          title: L10n.tr("screenCleaning.sheet.inputMonitoringTitle"),
          subtitle: L10n.tr("screenCleaning.sheet.inputMonitoringDesc"),
          granted: status.inputMonitoringGranted,
          onGrant: {
            coordinator.grantInputMonitoringPermission()
          }
        )

        if !ready {
          Text(L10n.tr("screenCleaning.sheet.permissionNotice"))
            .font(.system(size: 11))
            .foregroundStyle(Theme.brewAmber)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 2)
        }
      }
    }
  }

  private var safetyNoteStrip: some View {
    HStack(alignment: .top, spacing: 8) {
      Image(systemName: "shield.lefthalf.filled")
        .font(.system(size: 13, weight: .semibold))
        .foregroundStyle(Theme.accentBlue)
        .padding(.top, 1)
      Text(L10n.tr("screenCleaning.sheet.safetyNote"))
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.detail)
        .fixedSize(horizontal: false, vertical: true)
    }
    .padding(.horizontal, 12)
    .padding(.vertical, 10)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(Theme.soft, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    .overlay {
      RoundedRectangle(cornerRadius: 12, style: .continuous)
        .strokeBorder(Theme.edge, lineWidth: 0.7)
    }
  }

  private var actionFooter: some View {
    let canStart = coordinator.permissionStatus.canInterceptInput
    let isActive = coordinator.isActive
    return HStack(spacing: 10) {
      if canStart {
        Button {
          guard !coordinator.isActive else { return }
          coordinator.startCleaning()
          if coordinator.isActive {
            onClose()
          }
        } label: {
          HStack(spacing: 7) {
            Image(systemName: "sparkles")
            Text(L10n.tr("screenCleaning.sheet.startAction"))
          }
        }
        .buttonStyle(MacButtonStyle(.primary, wide: true))
        .disabled(isActive)
      } else {
        Button {
          coordinator.openMissingPermissionSettings()
        } label: {
          HStack(spacing: 7) {
            Image(systemName: "gearshape.fill")
            Text(L10n.tr("screenCleaning.sheet.openSettingsAction"))
          }
        }
        .buttonStyle(MacButtonStyle(.primary, wide: true))
      }
    }
  }

  /// 渲染单个可选倒计时时长预设的胶囊选择按钮。
  private func durationOptionButton(_ preset: ScreenCleaningDurationPreset) -> some View {
    let selected = coordinator.selectedPreset == preset
    return Button {
      if reduceMotion {
        coordinator.selectedPreset = preset
      } else {
        withAnimation(.snappy(duration: 0.22, extraBounce: 0.04)) {
          coordinator.selectedPreset = preset
        }
      }
    } label: {
      Text(preset.displayName)
        .font(.system(size: 12.5, weight: selected ? .semibold : .medium))
        .monospacedDigit()
        .foregroundStyle(selected ? Theme.accentBlue : Theme.ink)
        .frame(maxWidth: .infinity)
        .frame(height: 34)
        .background {
          RoundedRectangle(cornerRadius: 10, style: .continuous)
            .fill(
              selected
                ? Theme.accentBlue.opacity(colorScheme == .dark ? 0.24 : 0.14)
                : Theme.field.opacity(colorScheme == .dark ? 0.65 : 0.85)
            )
        }
        .overlay {
          RoundedRectangle(cornerRadius: 10, style: .continuous)
            .strokeBorder(
              selected ? Theme.accentBlue.opacity(0.65) : Theme.edge,
              lineWidth: selected ? 1.1 : 0.7
            )
        }
        .contentShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
    }
    .buttonStyle(.plain)
    .accessibilityAddTraits(selected ? .isSelected : [])
  }

  /// 渲染单项系统隐私权限的状态、用途说明与一键跳转授权入口。
  private func permissionRow(
    title: String,
    subtitle: String,
    granted: Bool,
    onGrant: @escaping () -> Void
  ) -> some View {
    HStack(spacing: 10) {
      Image(systemName: granted ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
        .font(.system(size: 15, weight: .semibold))
        .foregroundStyle(granted ? Theme.safeEmerald : Theme.brewAmber)
        .frame(width: 20)

      VStack(alignment: .leading, spacing: 2) {
        Text(title)
          .font(.system(size: 12.5, weight: .semibold))
          .foregroundStyle(Theme.ink)
        Text(subtitle)
          .font(.system(size: 11))
          .foregroundStyle(Theme.detail)
          .lineLimit(2)
          .fixedSize(horizontal: false, vertical: true)
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      if granted {
        StatusBadge(
          L10n.tr("screenCleaning.sheet.permissionGranted"),
          tint: Theme.safeEmerald,
          maxWidth: 96
        )
      } else {
        HStack(spacing: 6) {
          StatusBadge(
            L10n.tr("screenCleaning.sheet.permissionDenied"),
            tint: Theme.brewAmber,
            maxWidth: 96
          )
          GlassBubbleButton(
            L10n.tr("screenCleaning.sheet.grantAction"),
            systemImage: "arrow.up.right.square",
            tint: Theme.accentBlue,
            isProminent: true,
            action: onGrant
          )
        }
      }
    }
  }

  /// 渲染最近一次屏幕清洁会话结束原因的紧凑反馈横幅。
  private func completionBanner(reason: ScreenCleaningEndReason) -> some View {
    let isWarning =
      reason == .failsafeTriggered || reason == .tapDisabledBySystem || reason == .permissionDenied
    let tint = isWarning ? Theme.brewAmber : Theme.safeEmerald
    return HStack(spacing: 8) {
      Image(systemName: isWarning ? "exclamationmark.circle.fill" : "checkmark.circle.fill")
        .font(.system(size: 13, weight: .semibold))
        .foregroundStyle(tint)
      Text(reason.localizedDescription)
        .font(.system(size: 11.5, weight: .medium))
        .foregroundStyle(Theme.ink)
        .lineLimit(2)
        .fixedSize(horizontal: false, vertical: true)
      Spacer(minLength: 4)
    }
    .padding(.horizontal, 12)
    .padding(.vertical, 9)
    .background(
      tint.opacity(colorScheme == .dark ? 0.16 : 0.10),
      in: RoundedRectangle(cornerRadius: 11, style: .continuous)
    )
    .overlay {
      RoundedRectangle(cornerRadius: 11, style: .continuous)
        .strokeBorder(tint.opacity(0.32), lineWidth: 0.75)
    }
  }
}
