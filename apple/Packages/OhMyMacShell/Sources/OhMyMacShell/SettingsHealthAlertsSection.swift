// 偏好设置页后台健康告警阈值、废纸篓 `.app` 卸载残留监听开关与防骚扰冷却配置分区。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 偏好设置中的通知与健康告警阈值及废纸篓应用卸载残留监听配置分区视图。
public struct SettingsHealthAlertsSection: View {
  @Bindable private var coordinator: BackgroundDaemonCoordinator

  /// 使用共享后台守护协调器初始化健康告警设置分区视图。
  public init(coordinator: BackgroundDaemonCoordinator) {
    self.coordinator = coordinator
  }

  private var cfg: HealthAlertConfig {
    coordinator.healthAlertConfig
  }

  var displayedErrorMessage: String? {
    coordinator.healthAlertsError
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 7) {
      HStack {
        MacSectionTitle(L10n.tr("settings.healthAlerts.section"))
        Spacer()
        Label(
          cfg.enabled
            ? L10n.tr("settings.healthAlerts.badge.active")
            : L10n.tr("settings.healthAlerts.badge.paused"),
          systemImage: cfg.enabled ? "bell.badge.fill" : "bell.slash"
        )
        .font(.system(size: 11, weight: .medium))
        .foregroundStyle(cfg.enabled ? Theme.safeEmerald : Theme.brewAmber)
      }

      MacGroup {
        VStack(spacing: 0) {
          masterEnableRow
          MacRule()
          lowDiskPercentRow
          MacRule()
          lowDiskGBRow
          MacRule()
          trashOverflowRow
          MacRule()
          memoryPressurePercentRow
          MacRule()
          memorySamplesRow
          MacRule()
          cooldownRow
          MacRule()
          trashWatcherRow
          MacRule()
          hungAppsRow
          MacRule()
          malwareAlertsRow

          if let error = displayedErrorMessage {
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

  private var masterEnableRow: some View {
    HStack(spacing: 12) {
      VStack(alignment: .leading, spacing: 2) {
        Text(L10n.tr("settings.healthAlerts.enabled.title")).fontWeight(.medium)
        Text(L10n.tr("settings.healthAlerts.enabled.hint"))
          .font(.system(size: 11))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
      Spacer(minLength: 8)
      Toggle(
        L10n.tr("settings.healthAlerts.enabled.title"),
        isOn: binding(\.enabled)
      )
      .labelsHidden()
      .toggleStyle(.switch)
      .disabled(coordinator.isMutating)
    }
    .padding(.vertical, 9)
  }

  private var lowDiskPercentRow: some View {
    let options = Self.mergedOptions(
      HealthAlertConfig.lowDiskPercentOptions,
      current: cfg.lowDiskFreePercentThreshold
    )
    return thresholdPickerRow(title: L10n.tr("settings.healthAlerts.lowDiskPercent.title")) {
      Picker(
        L10n.tr("settings.healthAlerts.lowDiskPercent.title"),
        selection: binding(\.lowDiskFreePercentThreshold)
      ) {
        ForEach(options, id: \.self) { value in
          Text("\(value)%").tag(value)
        }
      }
      .labelsHidden()
      .pickerStyle(.menu)
      .frame(width: 118)
      .disabled(!cfg.enabled || coordinator.isMutating)
    }
  }

  private var lowDiskGBRow: some View {
    let options = Self.mergedOptions(
      HealthAlertConfig.lowDiskGBOptions,
      current: cfg.lowDiskFreeGBThreshold
    )
    return thresholdPickerRow(title: L10n.tr("settings.healthAlerts.lowDiskGB.title")) {
      Picker(
        L10n.tr("settings.healthAlerts.lowDiskGB.title"),
        selection: binding(\.lowDiskFreeGBThreshold)
      ) {
        ForEach(options, id: \.self) { value in
          Text("\(value) GB").tag(value)
        }
      }
      .labelsHidden()
      .pickerStyle(.menu)
      .frame(width: 118)
      .disabled(!cfg.enabled || coordinator.isMutating)
    }
  }

  private var trashOverflowRow: some View {
    let options = Self.mergedOptions(
      HealthAlertConfig.trashOverflowGBOptions,
      current: cfg.trashOverflowGBThreshold
    )
    return thresholdPickerRow(title: L10n.tr("settings.healthAlerts.trashOverflowGB.title")) {
      Picker(
        L10n.tr("settings.healthAlerts.trashOverflowGB.title"),
        selection: binding(\.trashOverflowGBThreshold)
      ) {
        ForEach(options, id: \.self) { value in
          Text("\(value) GB").tag(value)
        }
      }
      .labelsHidden()
      .pickerStyle(.menu)
      .frame(width: 118)
      .disabled(!cfg.enabled || coordinator.isMutating)
    }
  }

  private var memoryPressurePercentRow: some View {
    let options = Self.mergedOptions(
      HealthAlertConfig.memoryPercentOptions,
      current: cfg.memoryPressurePercentThreshold
    )
    return thresholdPickerRow(title: L10n.tr("settings.healthAlerts.memoryPercent.title")) {
      Picker(
        L10n.tr("settings.healthAlerts.memoryPercent.title"),
        selection: binding(\.memoryPressurePercentThreshold)
      ) {
        ForEach(options, id: \.self) { value in
          Text("\(value)%").tag(value)
        }
      }
      .labelsHidden()
      .pickerStyle(.menu)
      .frame(width: 118)
      .disabled(!cfg.enabled || coordinator.isMutating)
    }
  }

  private var memorySamplesRow: some View {
    let options = Self.mergedOptions(
      HealthAlertConfig.memorySampleOptions,
      current: cfg.memoryPressureSustainedSamples
    )
    return thresholdPickerRow(title: L10n.tr("settings.healthAlerts.memorySamples.title")) {
      Picker(
        L10n.tr("settings.healthAlerts.memorySamples.title"),
        selection: binding(\.memoryPressureSustainedSamples)
      ) {
        ForEach(options, id: \.self) { value in
          Text(L10n.tr("settings.healthAlerts.memorySamples.unit", Int64(value))).tag(value)
        }
      }
      .labelsHidden()
      .pickerStyle(.menu)
      .frame(width: 118)
      .disabled(!cfg.enabled || coordinator.isMutating)
    }
  }

  private var cooldownRow: some View {
    let options = Self.mergedOptions(
      HealthAlertConfig.cooldownMinuteOptions,
      current: cfg.cooldownMinutes
    )
    return thresholdPickerRow(title: L10n.tr("settings.healthAlerts.cooldown.title")) {
      Picker(
        L10n.tr("settings.healthAlerts.cooldown.title"),
        selection: binding(\.cooldownMinutes)
      ) {
        ForEach(options, id: \.self) { minutes in
          Text(Self.formatCooldown(minutes)).tag(minutes)
        }
      }
      .labelsHidden()
      .pickerStyle(.menu)
      .frame(width: 118)
      .disabled(!cfg.enabled || coordinator.isMutating)
    }
  }

  private var trashWatcherRow: some View {
    channelToggleRow(
      title: L10n.tr("settings.healthAlerts.trashWatcher.title"),
      hint: L10n.tr("settings.healthAlerts.trashWatcher.hint"),
      isOn: binding(\.trashAppWatcherEnabled)
    )
  }

  private var hungAppsRow: some View {
    channelToggleRow(
      title: L10n.tr("settings.healthAlerts.hungApps.title"),
      hint: L10n.tr("settings.healthAlerts.hungApps.hint"),
      isOn: binding(\.hungAppAlertsEnabled)
    )
  }

  private var malwareAlertsRow: some View {
    channelToggleRow(
      title: L10n.tr("settings.healthAlerts.malware.title"),
      hint: L10n.tr("settings.healthAlerts.malware.hint"),
      isOn: binding(\.malwareAlertsEnabled)
    )
  }

  /// 构造单行告警阈值选择器布局。
  private func thresholdPickerRow<Control: View>(
    title: String,
    @ViewBuilder control: () -> Control
  ) -> some View {
    HStack(spacing: 12) {
      Text(title)
        .foregroundStyle(cfg.enabled ? Theme.ink : Theme.detail)
      Spacer(minLength: 8)
      control()
    }
    .padding(.vertical, 7)
  }

  /// 构造单行告警通道开关布局。
  private func channelToggleRow(
    title: String,
    hint: String,
    isOn: Binding<Bool>
  ) -> some View {
    HStack(spacing: 12) {
      VStack(alignment: .leading, spacing: 2) {
        Text(title)
          .fontWeight(.medium)
          .foregroundStyle(cfg.enabled ? Theme.ink : Theme.detail)
        Text(hint)
          .font(.system(size: 11))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
      Spacer(minLength: 8)
      Toggle(title, isOn: isOn)
        .labelsHidden()
        .toggleStyle(.switch)
        .disabled(!cfg.enabled || coordinator.isMutating)
    }
    .padding(.vertical, 8)
  }

  /// 为健康告警配置字段生成异步持久化写回的双向绑定。
  private func binding<T: Sendable>(
    _ keyPath: WritableKeyPath<HealthAlertConfig, T>
  ) -> Binding<T> {
    Binding(
      get: { coordinator.healthAlertConfig[keyPath: keyPath] },
      set: { next in
        var updated = coordinator.healthAlertConfig
        updated[keyPath: keyPath] = next
        Task { await coordinator.updateHealthAlertConfig(updated) }
      }
    )
  }

  /// 确保当前持久化值始终包含在选择器候选集合内并按升序去重排列。
  private static func mergedOptions<T: Comparable>(_ presets: [T], current: T) -> [T] {
    if presets.contains(current) { return presets }
    return (presets + [current]).sorted()
  }

  /// 将冷却分钟数格式化为简洁的分钟或小时本地化标签。
  private static func formatCooldown(_ minutes: UInt32) -> String {
    if minutes >= 60 && minutes.isMultiple(of: 60) {
      return L10n.tr("settings.healthAlerts.cooldown.hours", Int64(minutes / 60))
    }
    return L10n.tr("settings.healthAlerts.cooldown.minutes", Int64(minutes))
  }
}
