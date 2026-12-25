// 偏好设置页实时恶意软件防护与后台定期增量查杀配置分区。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 偏好设置中的轻量级实时恶意软件监控开关、后台定期增量扫描频率与手动增量查杀分区视图。
public struct SettingsRealtimeProtectionSection: View {
  @Bindable private var coordinator: RealtimeProtectionCoordinator

  /// 使用共享实时防护生命周期协调器初始化设置分区视图。
  public init(coordinator: RealtimeProtectionCoordinator) {
    self.coordinator = coordinator
  }

  private var isActive: Bool {
    coordinator.status.isRunning
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 7) {
      HStack {
        MacSectionTitle(L10n.tr("settings.realtime.section"))
        Spacer()
        Label(
          isActive
            ? L10n.tr("settings.realtime.badge.active")
            : L10n.tr("settings.realtime.badge.paused"),
          systemImage: isActive ? "bolt.shield.fill" : "shield.slash"
        )
        .font(.system(size: 11, weight: .medium))
        .foregroundStyle(isActive ? Theme.safeEmerald : Theme.brewAmber)
      }

      MacGroup {
        VStack(spacing: 0) {
          realtimeToggleRow
          MacRule()
          frequencyPickerRow
          MacRule()
          autoNotifyRow
          MacRule()
          scopeAndExclusionRow
          MacRule()
          incrementalActionRow

          if let error = coordinator.lastError {
            MacRule()
            Text(error)
              .font(.system(size: 11.5))
              .foregroundStyle(Theme.dangerCoral)
              .frame(maxWidth: .infinity, alignment: .leading)
              .padding(.vertical, 8)
          }
        }
      }
    }
  }

  private var realtimeToggleRow: some View {
    HStack(spacing: 12) {
      VStack(alignment: .leading, spacing: 2) {
        Text(L10n.tr("settings.realtime.toggle.title")).fontWeight(.medium)
        Text(L10n.tr("settings.realtime.toggle.hint"))
          .font(.system(size: 11))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
      Spacer(minLength: 8)
      Toggle(
        L10n.tr("settings.realtime.toggle.title"),
        isOn: Binding(
          get: { coordinator.config.enabled },
          set: { next in
            Task { await coordinator.setRealtimeEnabled(next) }
          }
        )
      )
      .labelsHidden()
      .toggleStyle(.switch)
      .disabled(coordinator.isMutating)
    }
    .padding(.vertical, 9)
  }

  private var frequencyPickerRow: some View {
    HStack(spacing: 12) {
      VStack(alignment: .leading, spacing: 2) {
        Text(L10n.tr("settings.realtime.frequency.title")).fontWeight(.medium)
        Text(L10n.tr("settings.realtime.frequency.hint"))
          .font(.system(size: 11))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
      Spacer(minLength: 8)
      Picker(
        L10n.tr("settings.realtime.frequency.title"),
        selection: Binding(
          get: { coordinator.config.periodicFrequency },
          set: { next in
            Task { await coordinator.setPeriodicFrequency(next) }
          }
        )
      ) {
        ForEach(PeriodicScanFrequency.allCases) { option in
          Text(option.displayName).tag(option)
        }
      }
      .labelsHidden()
      .pickerStyle(.menu)
      .frame(width: 140)
      .disabled(coordinator.isMutating)
    }
    .padding(.vertical, 9)
  }

  private var autoNotifyRow: some View {
    HStack(spacing: 12) {
      VStack(alignment: .leading, spacing: 2) {
        Text(L10n.tr("settings.realtime.notify.title")).fontWeight(.medium)
        Text(L10n.tr("settings.realtime.notify.hint"))
          .font(.system(size: 11))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
      Spacer(minLength: 8)
      Toggle(
        L10n.tr("settings.realtime.notify.title"),
        isOn: Binding(
          get: { coordinator.config.autoNotify },
          set: { next in
            Task { await coordinator.setAutoNotify(next) }
          }
        )
      )
      .labelsHidden()
      .toggleStyle(.switch)
      .disabled(coordinator.isMutating)
    }
    .padding(.vertical, 9)
  }

  private var scopeAndExclusionRow: some View {
    VStack(alignment: .leading, spacing: 4) {
      Text(L10n.tr("settings.realtime.scope.title"))
        .font(.system(size: 11.5, weight: .medium))
        .foregroundStyle(Theme.ink)
      Text(L10n.tr("settings.realtime.scope.paths"))
        .font(.system(size: 11, design: .monospaced))
        .foregroundStyle(Theme.detail)
        .fixedSize(horizontal: false, vertical: true)
      Text(L10n.tr("settings.realtime.scope.exclusions"))
        .font(.system(size: 11))
        .foregroundStyle(Theme.detail)
        .fixedSize(horizontal: false, vertical: true)
    }
    .frame(maxWidth: .infinity, alignment: .leading)
    .padding(.vertical, 9)
  }

  private var incrementalActionRow: some View {
    HStack(spacing: 8) {
      Text(lastIncrementalSummary)
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.detail)
        .lineLimit(3)
        .fixedSize(horizontal: false, vertical: true)

      Spacer(minLength: 8)

      Button {
        Task { _ = await coordinator.runIncrementalScanNow() }
      } label: {
        HStack(spacing: 5) {
          if coordinator.isRunningIncrementalScan {
            ProgressView().controlSize(.small)
          } else {
            Image(systemName: "arrow.triangle.2.circlepath.circle")
          }
          Text(
            coordinator.isRunningIncrementalScan
              ? L10n.tr("settings.realtime.runningNow")
              : L10n.tr("settings.realtime.runNow")
          )
        }
      }
      .buttonStyle(MacButtonStyle(.secondary))
      .disabled(coordinator.isRunningIncrementalScan)
      .fixedSize()
    }
    .padding(.vertical, 10)
  }

  private var lastIncrementalSummary: String {
    guard let epoch = coordinator.status.lastIncrementalScanEpochSecs, epoch > 0 else {
      return L10n.tr("settings.realtime.neverIncremental")
    }
    let formatted = Self.formatEpochUTC(epoch)
    let skipped =
      coordinator.lastIncrementalReport?.skippedUnmodifiedCount
      ?? coordinator.status.lastIncrementalSkippedUnmodified
    return L10n.tr("settings.realtime.lastIncremental", formatted, Int64(skipped))
  }

  /// 将 Unix 秒级时间戳格式化为跨时区确定性的紧凑日期时间文本。
  private static func formatEpochUTC(_ epochSecs: Int64) -> String {
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "en_US_POSIX")
    formatter.timeZone = TimeZone(secondsFromGMT: 0)
    formatter.dateFormat = "yyyy-MM-dd HH:mm"
    return formatter.string(from: Date(timeIntervalSince1970: TimeInterval(epochSecs)))
  }
}
